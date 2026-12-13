//! Sender consistency: From versus display name, Reply-To, Return-Path, DKIM domain and link domains.

use katia_core::RiskLevel;

use crate::brands::{brands_in_name, is_official_for};
use crate::findings::{Findings, evidence};
use crate::links::{registrable, same_domain};
use crate::text::fold;

/// Sender data taken from the message headers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SenderInput {
    pub display_name: Option<String>,
    pub from_address: Option<String>,
    pub reply_to: Option<String>,
    pub return_path: Option<String>,
    pub dkim_domain: Option<String>,
}

/// Lowercase host part of an address.
pub fn host_of(address: &str) -> Option<String> {
    let (_, host) = address.trim().rsplit_once('@')?;
    let host = host.trim_matches(|c: char| c == '>' || c == '<' || c.is_whitespace());
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// Adds sender indicators. `link_domains` are the registrable domains of the links in the message.
pub fn check(input: &SenderInput, link_domains: &[String], findings: &mut Findings) {
    let from_host = input.from_address.as_deref().and_then(host_of);
    let from_domain = from_host.as_deref().and_then(registrable);
    let source = "local:cabecera_from";

    if let Some(name) = input.display_name.as_deref() {
        let folded = fold(name);
        for brand in brands_in_name(&folded) {
            let official = from_host
                .as_deref()
                .is_some_and(|host| is_official_for(host, brand));
            if !official {
                findings.add(
                    "remitente_nombre_enganoso",
                    "Nombre del remitente que imita una marca",
                    "El nombre visible menciona una marca, pero la dirección real del remitente no pertenece a ella.",
                    RiskLevel::High,
                    vec![
                        evidence("Nombre visible", name, source),
                        evidence("Marca", brand.name, "local:marcas"),
                        evidence(
                            "Dominio real",
                            from_host.as_deref().unwrap_or("(sin remitente)"),
                            source,
                        ),
                    ],
                );
            }
        }
        for word in name.split_whitespace() {
            let candidate: String = word
                .chars()
                .filter(|c| c.is_alphanumeric() || matches!(c, '@' | '.' | '-' | '_' | '+'))
                .collect::<String>()
                .to_ascii_lowercase();
            let Some((_, shown_host)) = candidate.rsplit_once('@') else {
                continue;
            };
            let shown_domain = registrable(shown_host);
            if shown_domain.is_some() && shown_domain != from_domain {
                findings.add(
                    "remitente_nombre_enganoso",
                    "Nombre del remitente que imita una dirección",
                    "El nombre visible contiene una dirección de correo distinta de la dirección real del remitente.",
                    RiskLevel::High,
                    vec![
                        evidence("Nombre visible", name, source),
                        evidence("Dirección mostrada", &candidate, source),
                        evidence(
                            "Dirección real",
                            input.from_address.as_deref().unwrap_or("(sin remitente)"),
                            source,
                        ),
                    ],
                );
            }
        }
    }

    if let (Some(reply), Some(from)) = (input.reply_to.as_deref(), from_domain.as_deref())
        && let Some(reply_domain) = host_of(reply).as_deref().and_then(registrable)
        && !same_domain(&reply_domain, from)
    {
        findings.add(
                    "reply_to_distinto",
                    "La respuesta se dirige a un dominio distinto del remitente",
                    "Las respuestas irían a otra organización. Es un patrón típico de estafas que desvían la conversación.",
                    RiskLevel::Medium,
                    vec![
                        evidence("Remitente", from, source),
                        evidence("Responder a", reply, "local:cabecera_reply_to"),
                    ],
                );
    }

    if let (Some(path), Some(from)) = (input.return_path.as_deref(), from_domain.as_deref())
        && let Some(path_domain) = host_of(path).as_deref().and_then(registrable)
        && !same_domain(&path_domain, from)
    {
        findings.add(
                    "return_path_distinto",
                    "Return-Path de otro dominio",
                    "El remitente técnico es de otro dominio. Es habitual en boletines y servicios de envío masivo, por eso es una señal débil.",
                    RiskLevel::Low,
                    vec![
                        evidence("Remitente", from, source),
                        evidence("Return-Path", path, "local:cabecera_return_path"),
                    ],
                );
    }

    if let (Some(dkim), Some(from)) = (input.dkim_domain.as_deref(), from_domain.as_deref())
        && !same_domain(dkim, from)
    {
        findings.add(
                "dkim_dominio_distinto",
                "La firma DKIM corresponde a otro dominio",
                "La firma no es del dominio del remitente. Puede ser un servicio de terceros autorizado; es una señal débil.",
                RiskLevel::Low,
                vec![
                    evidence("Remitente", from, source),
                    evidence("Dominio de firma", dkim, "local:cabecera_dkim"),
                ],
            );
    }

    if let Some(from) = from_domain.as_deref() {
        let external: Vec<String> = link_domains
            .iter()
            .filter(|domain| !same_domain(domain, from))
            .cloned()
            .collect();
        if !external.is_empty() {
            findings.add(
                "enlaces_fuera_del_dominio_remitente",
                "Enlaces a dominios distintos del remitente",
                "El mensaje enlaza a otros dominios. Puede ser normal (tiendas, servicios de terceros); compruébalo antes de abrir nada.",
                RiskLevel::Low,
                vec![
                    evidence("Remitente", from, source),
                    evidence("Dominios enlazados", &external.join(", "), "local:enlaces"),
                ],
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(findings: Findings) -> Vec<String> {
        findings
            .into_indicators()
            .into_iter()
            .map(|i| i.kind)
            .collect()
    }

    #[test]
    fn display_name_brand_spoofing_is_high() {
        let input = SenderInput {
            display_name: Some("Soporte BBVA".into()),
            from_address: Some("aviso@evil-mail.xyz".into()),
            ..SenderInput::default()
        };
        let mut findings = Findings::default();
        check(&input, &[], &mut findings);
        assert!(findings.has("remitente_nombre_enganoso"));
        assert!(findings.has_high());
    }

    #[test]
    fn official_sender_with_brand_name_is_not_flagged() {
        let input = SenderInput {
            display_name: Some("BBVA".into()),
            from_address: Some("avisos@bbva.es".into()),
            ..SenderInput::default()
        };
        let mut findings = Findings::default();
        check(&input, &[], &mut findings);
        assert!(!findings.has("remitente_nombre_enganoso"));
    }

    #[test]
    fn reply_to_and_link_domain_inconsistencies() {
        let input = SenderInput {
            display_name: None,
            from_address: Some("info@tienda-ejemplo.es".into()),
            reply_to: Some("cobros@otro-dominio.net".into()),
            return_path: None,
            dkim_domain: None,
        };
        let mut findings = Findings::default();
        check(&input, &["phish.xyz".to_string()], &mut findings);
        let found = kinds(findings);
        assert!(found.contains(&"reply_to_distinto".to_string()));
        assert!(found.contains(&"enlaces_fuera_del_dominio_remitente".to_string()));
    }
}
