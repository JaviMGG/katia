//! security.txt check (RFC 9116): one request to `/.well-known/security.txt`.

use chrono::{DateTime, Utc};
use katia_core::result::RiskLevel;

use super::{ev, unavailable};
use crate::model::{CheckResult, CheckStatus};
use crate::transport::Exchange;

const CATEGORY: &str = "security_txt";
const ID: &str = "security_txt";
const TITLE: &str = "Fichero security.txt (RFC 9116)";
const REF_RFC9116: &str = "https://www.rfc-editor.org/rfc/rfc9116";

/// Evaluates the response for `/.well-known/security.txt`.
pub fn evaluate(probe: Result<&Exchange, &str>, now: DateTime<Utc>) -> CheckResult {
    let exchange = match probe {
        Ok(exchange) => exchange,
        Err(reason) => return unavailable(ID, CATEGORY, TITLE, reason),
    };
    let refs = [REF_RFC9116];
    match exchange.status {
        200 => evaluate_body(exchange, now),
        300..=399 => CheckResult::new(ID, CATEGORY, TITLE, CheckStatus::Info, format!("La ruta responde {} con redirección; RFC 9116 recomienda servir el fichero directamente.", exchange.status))
            .confirmed()
            .evidence(vec![ev("Código HTTP", exchange.status.to_string(), "local:http")])
            .references(&refs),
        404 | 410 => CheckResult::new(ID, CATEGORY, TITLE, CheckStatus::Info, "No hay security.txt publicado. Es opcional, pero recomendable para recibir avisos de vulnerabilidades.")
            .confirmed()
            .evidence(vec![ev("Código HTTP", exchange.status.to_string(), "local:http")])
            .recommend("Publica /.well-known/security.txt con Contact y Expires.")
            .references(&refs),
        other => CheckResult::new(ID, CATEGORY, TITLE, CheckStatus::Info, format!("La ruta responde {other}; no se pudo evaluar el fichero."))
            .confirmed()
            .evidence(vec![ev("Código HTTP", other.to_string(), "local:http")])
            .references(&refs),
    }
}

fn evaluate_body(exchange: &Exchange, now: DateTime<Utc>) -> CheckResult {
    let refs = [REF_RFC9116];
    let text = String::from_utf8_lossy(&exchange.body);
    let fields = parse_fields(&text);
    let contacts: Vec<String> = fields
        .iter()
        .filter(|(key, _)| key == "contact")
        .map(|(_, value)| value.clone())
        .collect();
    let expires_text = fields
        .iter()
        .find(|(key, _)| key == "expires")
        .map(|(_, value)| value.clone());
    let expires = expires_text
        .as_deref()
        .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
        .map(|date| date.with_timezone(&Utc));

    let mut evidence = vec![ev("Contact", contacts.len().to_string(), "local:http")];
    if let Some(value) = &expires_text {
        evidence.push(ev("Expires", value.clone(), "local:http"));
    }
    if exchange.body_truncated {
        evidence.push(ev(
            "Aviso",
            "contenido truncado al límite de lectura",
            "local:http",
        ));
    }

    if contacts.is_empty() || expires_text.is_none() {
        return CheckResult::new(
            ID,
            CATEGORY,
            TITLE,
            CheckStatus::Warning,
            "Faltan campos obligatorios: RFC 9116 exige Contact y Expires.",
        )
        .severity(RiskLevel::Low)
        .evidence(evidence)
        .recommend("Añade al menos una línea Contact y una línea Expires con fecha RFC 3339.")
        .references(&refs);
    }
    match expires {
        Some(date) if date < now => CheckResult::new(
            ID,
            CATEGORY,
            TITLE,
            CheckStatus::Warning,
            "El campo Expires indica una fecha pasada.",
        )
        .severity(RiskLevel::Medium)
        .evidence(evidence)
        .recommend("Actualiza Expires con una fecha futura y revísala periódicamente.")
        .references(&refs),
        Some(_) => CheckResult::new(
            ID,
            CATEGORY,
            TITLE,
            CheckStatus::Pass,
            "security.txt publicado con Contact y Expires vigentes.",
        )
        .evidence(evidence)
        .references(&refs),
        None => CheckResult::new(
            ID,
            CATEGORY,
            TITLE,
            CheckStatus::Warning,
            "El campo Expires no tiene formato RFC 3339 válido.",
        )
        .severity(RiskLevel::Low)
        .evidence(evidence)
        .recommend("Usa fechas RFC 3339, por ejemplo 2030-01-01T00:00:00Z.")
        .references(&refs),
    }
}

/// Parses `Field: value` lines, skipping comments and blank lines. Field names are lowercased.
pub fn parse_fields(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key.trim().to_ascii_lowercase(), value.trim().to_string()))
        .filter(|(key, value)| !key.is_empty() && !value.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fields_and_skips_comments() {
        let fields = parse_fields(
            "# comment\nContact: mailto:sec@example.com\nExpires: 2030-01-01T00:00:00Z\n\n",
        );
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].0, "contact");
        assert_eq!(fields[1].1, "2030-01-01T00:00:00Z");
    }
}
