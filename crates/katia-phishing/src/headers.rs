//! Raw header analysis: header block splitting and unfolding, `Authentication-Results`,
//! `Received-SPF`, `DKIM-Signature` domain, and the `Received` chain.
//!
//! Absence of an authentication result is reported as [`AuthState::NoInformation`], never as a pass.

use katia_core::RiskLevel;
use mail_parser::DateTime;

use crate::findings::{Findings, evidence};
use crate::model::{AuthCheck, AuthState};

/// Tolerated clock difference between consecutive `Received` hops, in seconds.
const CLOCK_SKEW_SECONDS: i64 = 300;

/// One header field with its name in lowercase and its unfolded value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawHeader {
    pub name: String,
    pub value: String,
}

/// Returns the header block of a message (everything before the first blank line),
/// or the whole text when there is no blank line (headers pasted alone).
pub fn split_head(raw: &str) -> &str {
    let crlf = raw.find("\r\n\r\n");
    let lf = raw.find("\n\n");
    match (crlf, lf) {
        (Some(a), Some(b)) => &raw[..a.min(b)],
        (Some(a), None) => &raw[..a],
        (None, Some(b)) => &raw[..b],
        (None, None) => raw,
    }
}

/// Parses a header block. Continuation lines (starting with space or tab) are unfolded.
/// Lines that are not `name: value` fields (e.g. an mbox "From " line) are ignored.
pub fn parse_block(head: &str) -> Vec<RawHeader> {
    let mut headers: Vec<RawHeader> = Vec::new();
    for line in head.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(last) = headers.last_mut() {
                last.value.push(' ');
                last.value.push_str(line.trim());
            }
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            if !name.is_empty() && !name.contains(char::is_whitespace) {
                headers.push(RawHeader {
                    name: name.to_ascii_lowercase(),
                    value: value.trim().to_string(),
                });
            }
        }
    }
    headers
}

/// First value of a header (name compared in lowercase).
pub fn get<'a>(headers: &'a [RawHeader], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|header| header.name == name)
        .map(|header| header.value.as_str())
}

/// Result of one method inside an `Authentication-Results` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodResult {
    pub method: String,
    pub result: String,
    pub props: Vec<(String, String)>,
}

/// Removes RFC 5322 comments (nested parentheses) from a header value.
fn strip_comments(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut depth = 0usize;
    for c in value.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

/// Parses `Authentication-Results` (RFC 8601). The first field is the authserv-id and is skipped.
pub fn parse_authentication_results(value: &str) -> Vec<MethodResult> {
    strip_comments(value)
        .split(';')
        .skip(1)
        .filter_map(|segment| {
            let mut tokens = segment.split_whitespace();
            let (method, result) = tokens.next()?.split_once('=')?;
            let props = tokens
                .filter_map(|token| {
                    token
                        .split_once('=')
                        .map(|(key, val)| (key.to_ascii_lowercase(), val.to_string()))
                })
                .collect();
            Some(MethodResult {
                method: method.to_ascii_lowercase(),
                result: result.to_ascii_lowercase(),
                props,
            })
        })
        .collect()
}

/// Domain of the `d=` tag of a `DKIM-Signature` header, lowercase.
pub fn dkim_signing_domain(value: &str) -> Option<String> {
    strip_comments(value)
        .split(';')
        .map(str::trim)
        .find_map(|tag| tag.strip_prefix("d="))
        .map(|domain| domain.trim().to_ascii_lowercase())
        .filter(|domain| !domain.is_empty())
}

/// One `Received` hop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    pub from: Option<String>,
    pub by: Option<String>,
    /// Unix time of the hop, when the date parses.
    pub timestamp: Option<i64>,
}

fn parse_hop(value: &str) -> Hop {
    let (head, date) = match value.rsplit_once(';') {
        Some((head, date)) => (head, Some(date.trim())),
        None => (value, None),
    };
    let tokens: Vec<&str> = head.split_whitespace().collect();
    let after = |key: &str| {
        tokens
            .iter()
            .position(|token| token.eq_ignore_ascii_case(key))
            .and_then(|index| tokens.get(index + 1))
            .map(|token| (*token).to_string())
    };
    Hop {
        from: after("from"),
        by: after("by"),
        timestamp: date
            .and_then(DateTime::parse_rfc822)
            .map(|parsed| parsed.to_timestamp()),
    }
}

/// `Received` hops, newest first (the order of the header block).
pub fn received_hops(headers: &[RawHeader]) -> Vec<Hop> {
    headers
        .iter()
        .filter(|header| header.name == "received")
        .map(|header| parse_hop(&header.value))
        .collect()
}

/// Flags hops whose dates contradict the chain order beyond a tolerated clock skew.
pub fn check_hop_order(hops: &[Hop], findings: &mut Findings) {
    let mut violations = Vec::new();
    for pair in hops.windows(2) {
        let (newer, older) = (&pair[0], &pair[1]);
        if let (Some(newer_at), Some(older_at)) = (newer.timestamp, older.timestamp)
            && newer_at + CLOCK_SKEW_SECONDS < older_at
        {
            violations.push(evidence(
                "Salto",
                &format!(
                    "{} -> {}",
                    older.by.as_deref().unwrap_or("(desconocido)"),
                    newer.by.as_deref().unwrap_or("(desconocido)")
                ),
                "local:cabeceras_received",
            ));
        }
    }
    if !violations.is_empty() {
        findings.add(
            "cabeceras_orden_temporal",
            "Fechas de la cadena Received inconsistentes",
            "Algunas fechas de los saltos de servidor van en orden contrario al esperado. Puede deberse a relojes mal sincronizados o a cabeceras manipuladas.",
            RiskLevel::Low,
            violations,
        );
    }
}

fn state_of(result: &str) -> AuthState {
    match result {
        "pass" => AuthState::Pass,
        "fail" => AuthState::Fail,
        _ => AuthState::Other,
    }
}

/// Reads SPF, DKIM and DMARC results from the headers and adds indicators for failures.
///
/// Sources: the first `Authentication-Results` header (added by the final receiving server),
/// falling back to `Received-SPF` for SPF. Mechanisms without a result are `NoInformation`.
pub fn evaluate_auth(headers: &[RawHeader], findings: &mut Findings) -> Vec<AuthCheck> {
    let ar_methods = get(headers, "authentication-results")
        .map(parse_authentication_results)
        .unwrap_or_default();
    let find_method = |method: &str| ar_methods.iter().find(|m| m.method == method);
    let received_spf = get(headers, "received-spf")
        .and_then(|value| value.split_whitespace().next())
        .map(|word| {
            word.trim_matches(|c: char| !c.is_ascii_alphabetic())
                .to_ascii_lowercase()
        })
        .filter(|word| !word.is_empty());
    let has_dkim_signature = get(headers, "dkim-signature").is_some();

    let mut checks = Vec::with_capacity(3);

    let spf = if let Some(method) = find_method("spf") {
        AuthCheck {
            mechanism: "spf".into(),
            state: state_of(&method.result),
            result: Some(method.result.clone()),
            source: Some("Authentication-Results".into()),
        }
    } else if let Some(word) = received_spf {
        AuthCheck {
            mechanism: "spf".into(),
            state: state_of(&word),
            result: Some(word),
            source: Some("Received-SPF".into()),
        }
    } else {
        AuthCheck {
            mechanism: "spf".into(),
            state: AuthState::NoInformation,
            result: None,
            source: None,
        }
    };
    checks.push(spf);

    let dkim = match find_method("dkim") {
        Some(method) => AuthCheck {
            mechanism: "dkim".into(),
            state: state_of(&method.result),
            result: Some(method.result.clone()),
            source: Some("Authentication-Results".into()),
        },
        None => AuthCheck {
            mechanism: "dkim".into(),
            state: AuthState::NoInformation,
            result: None,
            source: has_dkim_signature
                .then(|| "DKIM-Signature presente, sin resultado".to_string()),
        },
    };
    checks.push(dkim);

    let dmarc = match find_method("dmarc") {
        Some(method) => AuthCheck {
            mechanism: "dmarc".into(),
            state: state_of(&method.result),
            result: Some(method.result.clone()),
            source: Some("Authentication-Results".into()),
        },
        None => AuthCheck {
            mechanism: "dmarc".into(),
            state: AuthState::NoInformation,
            result: None,
            source: None,
        },
    };
    checks.push(dmarc);

    for check in &checks {
        let source = check
            .source
            .clone()
            .unwrap_or_else(|| "sin información".into());
        let result = check
            .result
            .clone()
            .unwrap_or_else(|| "sin información".into());
        let evidence_items = vec![
            evidence(
                "Mecanismo",
                &check.mechanism.to_uppercase(),
                "local:cabeceras",
            ),
            evidence("Resultado", &result, &format!("cabecera: {source}")),
        ];
        match (check.mechanism.as_str(), check.state) {
            ("dmarc", AuthState::Fail) => findings.add(
                "autenticacion_dmarc_fallida",
                "DMARC no supera la comprobación",
                "El servidor receptor indica que el mensaje no supera DMARC. Es una señal fuerte de suplantación del dominio del remitente, aunque también puede deberse a un reenvío mal configurado.",
                RiskLevel::High,
                evidence_items,
            ),
            ("spf", AuthState::Fail) => findings.add(
                "autenticacion_spf_fallida",
                "SPF no supera la comprobación",
                "El servidor que envió el mensaje no está autorizado por el dominio del remitente según SPF.",
                RiskLevel::Medium,
                evidence_items,
            ),
            ("dkim", AuthState::Fail) => findings.add(
                "autenticacion_dkim_fallida",
                "DKIM no supera la comprobación",
                "La firma DKIM del mensaje no es válida. El contenido pudo alterarse o la firma no corresponde al dominio.",
                RiskLevel::Medium,
                evidence_items,
            ),
            ("dmarc", AuthState::Other) => findings.add(
                "autenticacion_dmarc_no_concluyente",
                "DMARC sin resultado concluyente",
                "El servidor receptor no ha podido confirmar la alineación DMARC (resultado distinto de pass o fail).",
                RiskLevel::Low,
                evidence_items,
            ),
            _ => {}
        }
    }
    checks
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "Authentication-Results: mx.receiver.example; spf=fail (sender IP 10.0.0.1 not permitted) smtp.mailfrom=bank.example;\r\n dkim=pass header.d=bank.example; dmarc=fail (p=REJECT) header.from=bank.example\r\nReceived: from a.example by mx.receiver.example; Mon, 1 Jan 2024 10:00:05 +0000\r\nReceived: from b.example by a.example; Mon, 1 Jan 2024 10:00:00 +0000\r\n";

    #[test]
    fn parses_unfolded_authentication_results() {
        let headers = parse_block(SAMPLE);
        let ar = get(&headers, "authentication-results").expect("header");
        let methods = parse_authentication_results(ar);
        assert_eq!(methods.len(), 3);
        assert_eq!(methods[0].method, "spf");
        assert_eq!(methods[0].result, "fail");
        assert_eq!(methods[2].result, "fail");
    }

    #[test]
    fn missing_results_are_no_information_not_pass() {
        let headers = parse_block("Subject: hola\r\nFrom: a@b.example\r\n");
        let mut findings = Findings::default();
        let checks = evaluate_auth(&headers, &mut findings);
        assert!(checks.iter().all(|c| c.state == AuthState::NoInformation));
        assert!(findings.into_indicators().is_empty());
    }

    #[test]
    fn failures_raise_heuristic_indicators() {
        let headers = parse_block(SAMPLE);
        let mut findings = Findings::default();
        let checks = evaluate_auth(&headers, &mut findings);
        assert_eq!(checks[1].state, AuthState::Pass);
        assert!(findings.has("autenticacion_dmarc_fallida"));
        assert!(findings.has("autenticacion_spf_fallida"));
        assert!(!findings.has("autenticacion_dkim_fallida"));
    }

    #[test]
    fn received_chain_order_and_skew() {
        let headers = parse_block(SAMPLE);
        let hops = received_hops(&headers);
        assert_eq!(hops.len(), 2);
        assert_eq!(hops[0].by.as_deref(), Some("mx.receiver.example"));
        let mut findings = Findings::default();
        check_hop_order(&hops, &mut findings);
        assert!(
            !findings.has("cabeceras_orden_temporal"),
            "5 s is within tolerance"
        );
    }

    #[test]
    fn splits_head_and_reads_dkim_domain() {
        let raw = "From: a@b.example\r\nSubject: x\r\n\r\nBody here";
        assert_eq!(split_head(raw), "From: a@b.example\r\nSubject: x");
        assert_eq!(
            dkim_signing_domain("v=1; a=rsa-sha256; d=Bank.Example; s=sel"),
            Some("bank.example".to_string())
        );
    }
}
