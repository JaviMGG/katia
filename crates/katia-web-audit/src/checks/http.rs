//! HTTP-to-HTTPS redirect check, based on one request to the plain `http` origin.

use katia_core::result::RiskLevel;

use super::{ev, unavailable};
use crate::model::{CheckResult, CheckStatus};
use crate::transport::Exchange;

const CATEGORY: &str = "http";
const ID: &str = "http_redirect";
const TITLE: &str = "Redirección de HTTP a HTTPS";
const REF_RFC9110: &str = "https://www.rfc-editor.org/rfc/rfc9110#name-redirection-3xx";
const REF_OWASP_TLS: &str = "https://owasp.org/www-project-cheat-sheets/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html";

/// Evaluates the response to `http://<domain>/`. `Err` carries why no response was obtained.
pub fn evaluate(probe: Result<&Exchange, &str>, domain: &str) -> CheckResult {
    let exchange = match probe {
        Ok(exchange) => exchange,
        Err(reason) => return unavailable(ID, CATEGORY, TITLE, reason),
    };
    let refs = [REF_RFC9110, REF_OWASP_TLS];
    let status = exchange.status;
    if (200..300).contains(&status) {
        return CheckResult::new(
            ID,
            CATEGORY,
            TITLE,
            CheckStatus::Fail,
            "El sitio sirve contenido por HTTP sin redirigir a HTTPS.",
        )
        .severity(RiskLevel::High)
        .confirmed()
        .evidence(vec![ev("Código HTTP", status.to_string(), "local:http")])
        .recommend("Redirige todo el tráfico HTTP a HTTPS con una respuesta 301 y activa HSTS.")
        .references(&refs);
    }
    if !(300..400).contains(&status) {
        return CheckResult::new(
            ID,
            CATEGORY,
            TITLE,
            CheckStatus::Info,
            format!("El origen HTTP responde {status}; no hay redirección que evaluar."),
        )
        .confirmed()
        .evidence(vec![ev("Código HTTP", status.to_string(), "local:http")])
        .references(&refs);
    }
    let Some(location) = exchange.header("location") else {
        return CheckResult::new(
            ID,
            CATEGORY,
            TITLE,
            CheckStatus::Warning,
            "Redirección sin cabecera Location.",
        )
        .severity(RiskLevel::Medium)
        .confirmed()
        .evidence(vec![ev("Código HTTP", status.to_string(), "local:http")])
        .references(&refs);
    };
    let target = exchange.url.join(location).ok();
    let evidence = vec![
        ev("Código HTTP", status.to_string(), "local:http"),
        ev("Destino", location, "local:http"),
    ];
    match target {
        Some(target) if target.scheme() == "https" && target.host_str() == Some(domain) => {
            CheckResult::new(
                ID,
                CATEGORY,
                TITLE,
                CheckStatus::Pass,
                "HTTP redirige al mismo host por HTTPS.",
            )
            .confirmed()
            .evidence(evidence)
            .references(&refs)
        }
        Some(target) if target.scheme() == "https" => CheckResult::new(
            ID,
            CATEGORY,
            TITLE,
            CheckStatus::Warning,
            "HTTP redirige por HTTPS a otro host.",
        )
        .severity(RiskLevel::Low)
        .confirmed()
        .evidence(evidence)
        .recommend("Revisa que el host de destino pertenezca al mismo titular.")
        .references(&refs),
        _ => CheckResult::new(
            ID,
            CATEGORY,
            TITLE,
            CheckStatus::Warning,
            "La redirección no lleva a HTTPS.",
        )
        .severity(RiskLevel::High)
        .confirmed()
        .evidence(evidence)
        .recommend("Redirige a https:// en el mismo host.")
        .references(&refs),
    }
}
