//! HTTP response header and cookie checks, evaluated on the final response of the main site.

use katia_core::result::RiskLevel;

use super::{ev, unavailable};
use crate::model::{CheckResult, CheckStatus};
use crate::transport::Exchange;

const CATEGORY_HTTP: &str = "http";
const CATEGORY_COOKIES: &str = "cookies";
const CATEGORY_DISCLOSURE: &str = "disclosure";
const REF_RFC6797: &str = "https://www.rfc-editor.org/rfc/rfc6797";
const REF_CSP: &str = "https://www.w3.org/TR/CSP3/";
const REF_XCTO: &str = "https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Content-Type-Options";
const REF_REFERRER: &str = "https://www.w3.org/TR/referrer-policy/";
const REF_PERMISSIONS: &str = "https://www.w3.org/TR/permissions-policy-1/";
const REF_OWASP_HEADERS: &str = "https://owasp.org/www-project-secure-headers/";
const REF_RFC6265: &str = "https://www.rfc-editor.org/rfc/rfc6265";
/// Minimum HSTS max-age considered adequate: 180 days.
pub const MIN_HSTS_MAX_AGE: u64 = 15_552_000;
const REFERRER_VALUES: &[&str] = &[
    "no-referrer",
    "no-referrer-when-downgrade",
    "same-origin",
    "origin",
    "strict-origin",
    "origin-when-cross-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
];

type Rule = fn(&Exchange) -> CheckResult;

struct Entry {
    id: &'static str,
    category: &'static str,
    title: &'static str,
    rule: Rule,
}

const RULES: &[Entry] = &[
    Entry {
        id: "https_response",
        category: CATEGORY_HTTP,
        title: "Respuesta HTTPS de la raíz",
        rule: https_response,
    },
    Entry {
        id: "hsts",
        category: CATEGORY_HTTP,
        title: "HSTS (Strict-Transport-Security)",
        rule: hsts,
    },
    Entry {
        id: "csp",
        category: CATEGORY_HTTP,
        title: "Content-Security-Policy",
        rule: csp,
    },
    Entry {
        id: "x_content_type_options",
        category: CATEGORY_HTTP,
        title: "X-Content-Type-Options",
        rule: x_content_type_options,
    },
    Entry {
        id: "referrer_policy",
        category: CATEGORY_HTTP,
        title: "Referrer-Policy",
        rule: referrer_policy,
    },
    Entry {
        id: "permissions_policy",
        category: CATEGORY_HTTP,
        title: "Permissions-Policy",
        rule: permissions_policy,
    },
    Entry {
        id: "clickjacking",
        category: CATEGORY_HTTP,
        title: "Protección contra clickjacking",
        rule: clickjacking,
    },
    Entry {
        id: "cookies",
        category: CATEGORY_COOKIES,
        title: "Atributos de cookies visibles",
        rule: cookies,
    },
    Entry {
        id: "server_disclosure",
        category: CATEGORY_DISCLOSURE,
        title: "Revelación de versión del servidor",
        rule: server_disclosure,
    },
];

/// Evaluates every header check. `root` is the final response of the main site, or the reason
/// it could not be obtained (then every check reports `Error`).
pub fn evaluate(root: Result<&Exchange, &str>) -> Vec<CheckResult> {
    RULES
        .iter()
        .map(|entry| match root {
            Ok(exchange) => (entry.rule)(exchange),
            Err(reason) => unavailable(entry.id, entry.category, entry.title, reason),
        })
        .collect()
}

/// Parses the `max-age` directive of an HSTS header value.
pub fn parse_max_age(value: &str) -> Option<u64> {
    value.split(';').find_map(|directive| {
        let directive = directive.trim();
        let (name, number) = directive.split_once('=')?;
        if name.trim().eq_ignore_ascii_case("max-age") {
            number.trim().trim_matches('"').parse().ok()
        } else {
            None
        }
    })
}

/// Lists the problems of a Content-Security-Policy for script execution.
pub fn csp_issues(policy: &str) -> Vec<String> {
    let directives: Vec<(String, Vec<String>)> = policy
        .split(';')
        .filter_map(|raw| {
            let mut tokens = raw.split_whitespace();
            let name = tokens.next()?.to_ascii_lowercase();
            Some((name, tokens.map(str::to_ascii_lowercase).collect()))
        })
        .collect();
    let script_sources = directives
        .iter()
        .find(|(name, _)| name == "script-src")
        .or_else(|| directives.iter().find(|(name, _)| name == "default-src"));
    let Some((_, sources)) = script_sources else {
        return vec![
            "no define script-src ni default-src: los scripts no están restringidos".into(),
        ];
    };
    let mut issues = Vec::new();
    if sources.iter().any(|source| source == "'unsafe-inline'") {
        issues.push("permite scripts en línea ('unsafe-inline')".into());
    }
    if sources.iter().any(|source| source == "'unsafe-eval'") {
        issues.push("permite evaluación de código ('unsafe-eval')".into());
    }
    if sources.iter().any(|source| source == "*") {
        issues.push("usa el comodín (*) para scripts".into());
    }
    issues
}

fn https_response(exchange: &Exchange) -> CheckResult {
    let id = "https_response";
    let title = "Respuesta HTTPS de la raíz";
    let status = exchange.status;
    let detail = if (200..300).contains(&status) {
        format!("La raíz responde {status}.")
    } else {
        format!(
            "La raíz responde {status}; las cabeceras se evalúan igualmente sobre esa respuesta."
        )
    };
    let check_status = if (200..300).contains(&status) {
        CheckStatus::Pass
    } else {
        CheckStatus::Info
    };
    CheckResult::new(id, CATEGORY_HTTP, title, check_status, detail)
        .confirmed()
        .evidence(vec![ev("Código", status.to_string(), "local:http")])
}

fn hsts(exchange: &Exchange) -> CheckResult {
    let id = "hsts";
    let title = "HSTS (Strict-Transport-Security)";
    let refs = [REF_RFC6797, REF_OWASP_HEADERS];
    match exchange.header("strict-transport-security") {
        None => CheckResult::new(id, CATEGORY_HTTP, title, CheckStatus::Warning, "La respuesta no envía Strict-Transport-Security.")
            .severity(RiskLevel::Medium)
            .evidence(vec![ev("Cabecera", "ausente", "local:http")])
            .recommend("Envía Strict-Transport-Security con max-age de al menos 15552000 (180 días); añade includeSubDomains si todos los subdominios usan HTTPS.")
            .references(&refs),
        Some(value) => match parse_max_age(value) {
            Some(age) if age >= MIN_HSTS_MAX_AGE => CheckResult::new(id, CATEGORY_HTTP, title, CheckStatus::Pass, format!("max-age={age} segundos."))
                .evidence(vec![ev("Cabecera", value, "local:http")])
                .references(&refs),
            Some(age) => CheckResult::new(id, CATEGORY_HTTP, title, CheckStatus::Warning, format!("max-age={age} segundos es inferior a 180 días."))
                .severity(RiskLevel::Low)
                .evidence(vec![ev("Cabecera", value, "local:http")])
                .recommend("Aumenta max-age a al menos 15552000 segundos.")
                .references(&refs),
            None => CheckResult::new(id, CATEGORY_HTTP, title, CheckStatus::Warning, "La cabecera no contiene un max-age válido.")
                .severity(RiskLevel::Medium)
                .evidence(vec![ev("Cabecera", value, "local:http")])
                .recommend("Define max-age en Strict-Transport-Security.")
                .references(&refs),
        },
    }
}

fn csp(exchange: &Exchange) -> CheckResult {
    let id = "csp";
    let title = "Content-Security-Policy";
    let refs = [REF_CSP, REF_OWASP_HEADERS];
    let enforced = exchange.header("content-security-policy");
    let report_only = exchange.header("content-security-policy-report-only");
    match (enforced, report_only) {
        (None, None) => CheckResult::new(id, CATEGORY_HTTP, title, CheckStatus::Warning, "No hay Content-Security-Policy.")
            .severity(RiskLevel::Medium)
            .evidence(vec![ev("Cabecera", "ausente", "local:http")])
            .recommend("Define una política que restrinja scripts (script-src sin 'unsafe-inline' ni 'unsafe-eval').")
            .references(&refs),
        (None, Some(_)) => CheckResult::new(id, CATEGORY_HTTP, title, CheckStatus::Warning, "Solo hay CSP en modo informativo (Report-Only): no bloquea nada.")
            .severity(RiskLevel::Medium)
            .evidence(vec![ev("Cabecera", "content-security-policy-report-only", "local:http")])
            .recommend("Pasa a Content-Security-Policy cuando los informes no muestren incidencias legítimas.")
            .references(&refs),
        (Some(policy), _) => {
            let issues = csp_issues(policy);
            if issues.is_empty() {
                CheckResult::new(id, CATEGORY_HTTP, title, CheckStatus::Pass, "La política restringe la ejecución de scripts.")
                    .evidence(vec![ev("Cabecera", policy, "local:http")])
                    .references(&refs)
            } else {
                CheckResult::new(id, CATEGORY_HTTP, title, CheckStatus::Warning, format!("La política {}.", issues.join("; ")))
                    .severity(RiskLevel::Medium)
                    .evidence(vec![ev("Cabecera", policy, "local:http")])
                    .recommend("Elimina 'unsafe-inline', 'unsafe-eval' y el comodín de script-src; usa nonces o hashes.")
                    .references(&refs)
            }
        }
    }
}

fn x_content_type_options(exchange: &Exchange) -> CheckResult {
    let id = "x_content_type_options";
    let title = "X-Content-Type-Options";
    let refs = [REF_XCTO];
    match exchange.header("x-content-type-options") {
        Some(value) if value.eq_ignore_ascii_case("nosniff") => CheckResult::new(
            id,
            CATEGORY_HTTP,
            title,
            CheckStatus::Pass,
            "Valor nosniff presente.",
        )
        .references(&refs),
        Some(value) => CheckResult::new(
            id,
            CATEGORY_HTTP,
            title,
            CheckStatus::Warning,
            format!("Valor no válido: {value}."),
        )
        .severity(RiskLevel::Low)
        .evidence(vec![ev("Cabecera", value, "local:http")])
        .recommend("Envía X-Content-Type-Options: nosniff.")
        .references(&refs),
        None => CheckResult::new(
            id,
            CATEGORY_HTTP,
            title,
            CheckStatus::Warning,
            "La cabecera no está presente.",
        )
        .severity(RiskLevel::Low)
        .evidence(vec![ev("Cabecera", "ausente", "local:http")])
        .recommend("Envía X-Content-Type-Options: nosniff.")
        .references(&refs),
    }
}

fn referrer_policy(exchange: &Exchange) -> CheckResult {
    let id = "referrer_policy";
    let title = "Referrer-Policy";
    let refs = [REF_REFERRER];
    let Some(value) = exchange.header("referrer-policy") else {
        return CheckResult::new(
            id,
            CATEGORY_HTTP,
            title,
            CheckStatus::Warning,
            "La cabecera no está presente.",
        )
        .severity(RiskLevel::Low)
        .evidence(vec![ev("Cabecera", "ausente", "local:http")])
        .recommend("Envía Referrer-Policy: strict-origin-when-cross-origin (o más restrictiva).")
        .references(&refs);
    };
    // Browsers apply the last recognized token of a comma-separated list.
    let effective = value
        .split(',')
        .map(|token| token.trim().to_ascii_lowercase())
        .rfind(|token| REFERRER_VALUES.contains(&token.as_str()));
    match effective.as_deref() {
        Some("unsafe-url") => CheckResult::new(
            id,
            CATEGORY_HTTP,
            title,
            CheckStatus::Warning,
            "unsafe-url envía la URL completa a terceros.",
        )
        .severity(RiskLevel::Medium)
        .evidence(vec![ev("Cabecera", value, "local:http")])
        .recommend("Usa strict-origin-when-cross-origin o una política más restrictiva.")
        .references(&refs),
        Some(_) => CheckResult::new(
            id,
            CATEGORY_HTTP,
            title,
            CheckStatus::Pass,
            "Política de referencia declarada.",
        )
        .evidence(vec![ev("Cabecera", value, "local:http")])
        .references(&refs),
        None => CheckResult::new(
            id,
            CATEGORY_HTTP,
            title,
            CheckStatus::Warning,
            "El valor no contiene una política reconocida.",
        )
        .severity(RiskLevel::Low)
        .evidence(vec![ev("Cabecera", value, "local:http")])
        .recommend("Usa strict-origin-when-cross-origin.")
        .references(&refs),
    }
}

fn permissions_policy(exchange: &Exchange) -> CheckResult {
    let id = "permissions_policy";
    let title = "Permissions-Policy";
    let refs = [REF_PERMISSIONS];
    let value = exchange
        .header("permissions-policy")
        .or_else(|| exchange.header("feature-policy"));
    match value {
        Some(value) => CheckResult::new(id, CATEGORY_HTTP, title, CheckStatus::Pass, "Hay una política de funciones del navegador declarada.")
            .evidence(vec![ev("Cabecera", value, "local:http")])
            .references(&refs),
        None => CheckResult::new(id, CATEGORY_HTTP, title, CheckStatus::Warning, "No se declaran restricciones de funciones del navegador.")
            .severity(RiskLevel::Low)
            .evidence(vec![ev("Cabecera", "ausente", "local:http")])
            .recommend("Desactiva las funciones que la aplicación no usa, p. ej. Permissions-Policy: camera=(), microphone=(), geolocation=().")
            .references(&refs),
    }
}

fn clickjacking(exchange: &Exchange) -> CheckResult {
    let id = "clickjacking";
    let title = "Protección contra clickjacking";
    let refs = [REF_OWASP_HEADERS];
    let frame_options = exchange
        .header("x-frame-options")
        .map(|value| value.to_ascii_lowercase());
    let frame_ancestors = exchange
        .header("content-security-policy")
        .map(|policy| policy.to_ascii_lowercase().contains("frame-ancestors"))
        .unwrap_or(false);
    let xfo_ok = matches!(frame_options.as_deref(), Some("deny") | Some("sameorigin"));
    if xfo_ok || frame_ancestors {
        CheckResult::new(
            id,
            CATEGORY_HTTP,
            title,
            CheckStatus::Pass,
            "El sitio limita el enmarcado de sus páginas.",
        )
        .references(&refs)
    } else {
        CheckResult::new(
            id,
            CATEGORY_HTTP,
            title,
            CheckStatus::Warning,
            "No hay X-Frame-Options ni frame-ancestors en CSP.",
        )
        .severity(RiskLevel::Low)
        .evidence(vec![ev("X-Frame-Options", "ausente", "local:http")])
        .recommend("Envía frame-ancestors 'none' (o 'self') en CSP, o X-Frame-Options: DENY.")
        .references(&refs)
    }
}

fn server_disclosure(exchange: &Exchange) -> CheckResult {
    let id = "server_disclosure";
    let title = "Revelación de versión del servidor";
    let mut evidence = Vec::new();
    if let Some(server) = exchange.header("server") {
        evidence.push(ev("Server", server, "local:http"));
    }
    if let Some(powered) = exchange.header("x-powered-by") {
        evidence.push(ev("X-Powered-By", powered, "local:http"));
    }
    let server_has_version = exchange
        .header("server")
        .map(|value| value.chars().any(|c| c.is_ascii_digit()))
        .unwrap_or(false);
    if server_has_version || exchange.header("x-powered-by").is_some() {
        CheckResult::new(
            id,
            CATEGORY_DISCLOSURE,
            title,
            CheckStatus::Warning,
            "Las cabeceras revelan software o versión.",
        )
        .severity(RiskLevel::Low)
        .evidence(evidence)
        .recommend(
            "Elimina o reduce las cabeceras Server y X-Powered-By para no revelar versiones.",
        )
        .references(&[REF_OWASP_HEADERS])
    } else {
        CheckResult::new(
            id,
            CATEGORY_DISCLOSURE,
            title,
            CheckStatus::Pass,
            "No se revelan versiones en las cabeceras.",
        )
    }
}

/// One parsed `Set-Cookie` header. Only attributes are kept, never the value.
#[derive(Debug, Clone, PartialEq)]
pub struct CookieAttributes {
    pub name: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<String>,
}

/// Parses the name and attribute flags of a `Set-Cookie` line.
pub fn parse_set_cookie(line: &str) -> Option<CookieAttributes> {
    let mut parts = line.split(';');
    let name = parts.next()?.split('=').next()?.trim();
    if name.is_empty() {
        return None;
    }
    let mut attributes = CookieAttributes {
        name: name.to_string(),
        secure: false,
        http_only: false,
        same_site: None,
    };
    for part in parts {
        let (key, value) = match part.split_once('=') {
            Some((key, value)) => (key.trim(), Some(value.trim())),
            None => (part.trim(), None),
        };
        match key.to_ascii_lowercase().as_str() {
            "secure" => attributes.secure = true,
            "httponly" => attributes.http_only = true,
            "samesite" => attributes.same_site = value.map(str::to_ascii_lowercase),
            _ => {}
        }
    }
    Some(attributes)
}

fn cookies(exchange: &Exchange) -> CheckResult {
    let id = "cookies";
    let title = "Atributos de cookies visibles";
    let refs = [REF_RFC6265];
    let https = exchange.url.scheme() == "https";
    let parsed: Vec<CookieAttributes> = exchange
        .header_values("set-cookie")
        .into_iter()
        .filter_map(parse_set_cookie)
        .collect();
    if parsed.is_empty() {
        return CheckResult::new(
            id,
            CATEGORY_COOKIES,
            title,
            CheckStatus::Info,
            "La respuesta analizada no establece cookies.",
        )
        .references(&refs);
    }
    let mut issues: Vec<String> = Vec::new();
    let mut severity = RiskLevel::Low;
    let mut evidence = Vec::new();
    for cookie in &parsed {
        let same_site = cookie
            .same_site
            .clone()
            .unwrap_or_else(|| "no definido".into());
        evidence.push(ev(
            &format!("Cookie {}", cookie.name),
            format!(
                "Secure={}, HttpOnly={}, SameSite={}",
                yes_no(cookie.secure),
                yes_no(cookie.http_only),
                same_site
            ),
            "local:http",
        ));
        if https && !cookie.secure {
            issues.push(format!("{}: sin Secure", cookie.name));
            severity = RiskLevel::Medium;
        }
        if cookie.same_site.as_deref() == Some("none") && !cookie.secure {
            issues.push(format!("{}: SameSite=None sin Secure", cookie.name));
            severity = RiskLevel::Medium;
        }
        if !cookie.http_only {
            issues.push(format!("{}: sin HttpOnly", cookie.name));
        }
        if cookie.same_site.is_none() {
            issues.push(format!("{}: sin SameSite", cookie.name));
        }
    }
    if issues.is_empty() {
        CheckResult::new(
            id,
            CATEGORY_COOKIES,
            title,
            CheckStatus::Pass,
            format!("{} cookie(s) con atributos de seguridad.", parsed.len()),
        )
        .evidence(evidence)
        .references(&refs)
    } else {
        CheckResult::new(id, CATEGORY_COOKIES, title, CheckStatus::Warning, issues.join("; "))
            .severity(severity)
            .evidence(evidence)
            .recommend("Define Secure, HttpOnly y SameSite en las cookies de sesión. HttpOnly puede omitirse solo si el script la necesita.")
            .references(&refs)
    }
}

fn yes_no(flag: bool) -> &'static str {
    if flag { "sí" } else { "no" }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hsts_max_age() {
        assert_eq!(
            parse_max_age("max-age=31536000; includeSubDomains"),
            Some(31_536_000)
        );
        assert_eq!(parse_max_age("includeSubDomains"), None);
        assert_eq!(parse_max_age("MAX-AGE=\"100\""), Some(100));
    }

    #[test]
    fn flags_unsafe_csp_sources() {
        assert!(csp_issues("default-src 'self'; script-src 'self'").is_empty());
        let unsafe_issues = csp_issues("script-src 'self' 'unsafe-inline' 'unsafe-eval' *");
        assert_eq!(unsafe_issues.len(), 3);
        assert_eq!(csp_issues("img-src *").len(), 1);
    }

    #[test]
    fn parses_set_cookie_attributes_without_value() {
        let cookie = parse_set_cookie("sid=secret123; Path=/; Secure; HttpOnly; SameSite=Strict")
            .expect("cookie");
        assert_eq!(cookie.name, "sid");
        assert!(cookie.secure && cookie.http_only);
        assert_eq!(cookie.same_site.as_deref(), Some("strict"));
        assert!(parse_set_cookie("=x").is_none());
    }
}
