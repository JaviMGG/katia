//! URL and domain extraction and the deterministic checks on each target.
//!
//! Nothing here touches the network. Hosts are parsed with the WHATWG URL parser (`url`) and
//! reduced to registrable domains with the Public Suffix List (`psl`).

use std::sync::OnceLock;

use katia_core::RiskLevel;
use regex::Regex;
use url::{Host, Url};

use crate::brands::{self, is_official_host};
use crate::findings::{Findings, evidence};
use crate::model::{ExtractedLink, LinkOrigin};
use crate::text::trim_trailing_punctuation;

const URL_PATTERN: &str = r#"(?i)\b(?:https?://|www\.)[^\s<>"'`«»]+"#;
const BARE_DOMAIN_PATTERN: &str = r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b";

/// Byte span and cleaned text of one URL found in plain text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlMatch {
    pub start: usize,
    pub end: usize,
    pub raw: String,
}

fn url_regex() -> Option<&'static Regex> {
    static CELL: OnceLock<Option<Regex>> = OnceLock::new();
    CELL.get_or_init(|| Regex::new(URL_PATTERN).ok()).as_ref()
}

fn bare_regex() -> Option<&'static Regex> {
    static CELL: OnceLock<Option<Regex>> = OnceLock::new();
    CELL.get_or_init(|| Regex::new(BARE_DOMAIN_PATTERN).ok())
        .as_ref()
}

/// Finds `http(s)://` and `www.` URLs in plain text.
pub fn find_urls(text: &str) -> Vec<UrlMatch> {
    let Some(regex) = url_regex() else {
        return Vec::new();
    };
    regex
        .find_iter(text)
        .filter_map(|found| {
            let cleaned = trim_trailing_punctuation(found.as_str());
            (!cleaned.is_empty()).then(|| UrlMatch {
                start: found.start(),
                end: found.start() + cleaned.len(),
                raw: cleaned.to_string(),
            })
        })
        .collect()
}

/// Lowercase domain candidates written without a scheme, outside of any URL span and
/// validated against the Public Suffix List (so `report.pdf` is not a domain).
pub fn find_bare_domains(text: &str, urls: &[UrlMatch]) -> Vec<String> {
    let Some(regex) = bare_regex() else {
        return Vec::new();
    };
    regex
        .find_iter(text)
        .filter(|found| {
            !urls
                .iter()
                .any(|url| found.start() >= url.start && found.start() < url.end)
        })
        .filter_map(|found| {
            let candidate = found.as_str().to_ascii_lowercase();
            known_suffix(&candidate).then_some(candidate)
        })
        .collect()
}

/// Whether the final label of `name` is a suffix listed in the Public Suffix List.
/// The lookup in `psl::domain_str` falls back to a wildcard rule, so it cannot answer this.
fn known_suffix(name: &str) -> bool {
    psl::suffix(name.as_bytes()).is_some_and(|suffix| suffix.is_known())
}

/// Registrable domain (eTLD+1) of a host, or the host itself for IP literals.
/// `None` when the Public Suffix List does not recognise the name.
pub fn registrable(host: &str) -> Option<String> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Some(host);
    }
    psl::domain_str(&host).map(|domain| domain.to_ascii_lowercase())
}

/// What a link points to, after parsing. Never followed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Scheme when the text parsed as a URL; `None` for bare domains and unparseable values.
    pub scheme: Option<String>,
    pub host: Option<String>,
    pub domain: Option<String>,
    pub is_ip: bool,
    pub has_userinfo: bool,
    pub port: Option<u16>,
}

impl Target {
    fn empty() -> Self {
        Self {
            scheme: None,
            host: None,
            domain: None,
            is_ip: false,
            has_userinfo: false,
            port: None,
        }
    }
}

/// Parses an href or a URL found in text.
pub fn target_from_url(raw: &str) -> Target {
    let candidate = if raw.to_ascii_lowercase().starts_with("www.") {
        format!("http://{raw}")
    } else {
        raw.to_string()
    };
    let Ok(parsed) = Url::parse(&candidate) else {
        return Target::empty();
    };
    let host_text = parsed.host_str().map(str::to_string);
    let is_ip = matches!(parsed.host(), Some(Host::Ipv4(_) | Host::Ipv6(_)));
    let domain = host_text.as_deref().and_then(registrable);
    Target {
        scheme: Some(parsed.scheme().to_string()),
        host: host_text,
        domain,
        is_ip,
        has_userinfo: !parsed.username().is_empty() || parsed.password().is_some(),
        port: parsed.port(),
    }
}

/// Target for a bare domain name.
pub fn target_from_domain(domain: &str) -> Target {
    Target {
        scheme: None,
        host: Some(domain.to_string()),
        domain: registrable(domain),
        is_ip: false,
        has_userinfo: false,
        port: None,
    }
}

/// Builds a link record from a target.
pub fn link_record(
    url: &str,
    origin: LinkOrigin,
    target: &Target,
    visible: Option<String>,
) -> ExtractedLink {
    ExtractedLink {
        url: url.to_string(),
        origin,
        host: target.host.clone(),
        domain: target.domain.clone(),
        visible_text: visible,
    }
}

/// Registrable domains of every domain-like string in `text` (URLs and bare domains).
pub fn domains_in_text(text: &str) -> Vec<String> {
    let urls = find_urls(text);
    let mut domains: Vec<String> = urls
        .iter()
        .filter_map(|url| target_from_url(&url.raw).domain)
        .collect();
    for bare in find_bare_domains(text, &urls) {
        if let Some(domain) = registrable(&bare) {
            domains.push(domain);
        }
    }
    domains.sort();
    domains.dedup();
    domains
}

/// Checks one target (URL, href or bare domain). Adds heuristic indicators to `findings`.
pub fn check_target(url: &str, origin: LinkOrigin, target: &Target, findings: &mut Findings) {
    let source = match origin {
        LinkOrigin::Text => "local:texto",
        LinkOrigin::BareDomain => "local:dominio",
        LinkOrigin::HtmlAnchor => "local:html_enlace",
        LinkOrigin::HtmlResource => "local:html_recurso",
    };
    let Some(host) = target.host.as_deref() else {
        if origin == LinkOrigin::HtmlAnchor {
            findings.add(
                "url_no_valida",
                "Enlace que no se puede interpretar",
                "El destino del enlace no es una dirección web reconocible.",
                RiskLevel::Medium,
                vec![evidence("Destino", url, source)],
            );
        }
        return;
    };
    let item = |label: &str| evidence(label, url, source);

    if let Some(scheme) = target.scheme.as_deref()
        && scheme != "http"
        && scheme != "https"
    {
        findings.add(
                "url_esquema_no_web",
                "Enlace con un esquema que no es web",
                "El enlace usa un esquema (javascript, data, file, ftp...) que puede ejecutar código o cargar contenido sin que el usuario lo vea.",
                RiskLevel::High,
                vec![item("Esquema")],
            );
    }
    if target.has_userinfo {
        findings.add(
            "url_credenciales_en_url",
            "URL con credenciales embebidas",
            "Una URL con usuario@ delante del host oculta el destino real a simple vista.",
            RiskLevel::High,
            vec![item("Enlace")],
        );
    }
    if target.is_ip {
        findings.add(
            "url_ip_literal",
            "Enlace a una dirección IP",
            "Los servicios legítimos casi nunca piden datos desde una IP directa.",
            RiskLevel::High,
            vec![item("Enlace")],
        );
    }
    if host.contains("xn--") {
        findings.add(
            "url_punycode",
            "Dominio con caracteres Unicode codificados (punycode)",
            "Los dominios con punycode pueden imitar letras de otra escritura (ataque homógrafo).",
            RiskLevel::Medium,
            vec![item("Host")],
        );
    }
    let lookalikes = brands::lookalike_brands(host);
    if !lookalikes.is_empty() {
        let names: Vec<&str> = lookalikes.iter().map(|brand| brand.name).collect();
        findings.add(
            "url_suplantacion_marca",
            "Dominio que imita una marca conocida",
            "El host contiene el nombre de una marca pero no es uno de sus dominios oficiales. Puede ser una suplantación; también puede ser una filial o un servicio de terceros.",
            RiskLevel::High,
            vec![item("Host"), evidence("Marca", &names.join(", "), "local:marcas")],
        );
    }
    if brands::is_shortener(host) {
        findings.add(
            "url_acortador",
            "Enlace acortado",
            "Un acortador oculta el destino final. No se puede comprobar sin seguir el enlace, que KATIA no hace.",
            RiskLevel::Medium,
            vec![item("Enlace")],
        );
    }
    if brands::has_risky_tld(host) {
        findings.add(
            "url_tld_de_riesgo",
            "Dominio con una extensión muy usada en campañas",
            "La extensión del dominio aparece con frecuencia en campañas de phishing. Es una señal débil por sí sola.",
            RiskLevel::Medium,
            vec![item("Host")],
        );
    }
    if let Some(port) = target.port
        && port != 80
        && port != 443
    {
        findings.add(
            "url_puerto_no_estandar",
            "Enlace con puerto no estándar",
            "Un puerto distinto de 80 o 443 en un sitio público es poco habitual.",
            RiskLevel::Low,
            vec![item("Enlace")],
        );
    }
    if host.split('.').count() >= 5 && !target.is_ip {
        findings.add(
            "url_subdominios_profundos",
            "Dominio con muchos subdominios",
            "Los subdominios encadenados se usan para aparentar un nombre legítimo al inicio del host.",
            RiskLevel::Low,
            vec![item("Host")],
        );
    }
    if let Some(domain) = target.domain.as_deref() {
        let first_label = domain.split('.').next().unwrap_or_default();
        if first_label.matches('-').count() >= 3 {
            findings.add(
                "url_guiones_multiples",
                "Nombre de dominio con varios guiones",
                "Los nombres con muchos guiones (p. ej. banco-cuenta-verificar-acceso) son habituales en dominios falsos.",
                RiskLevel::Low,
                vec![item("Dominio")],
            );
        }
    }
}

/// Compares the domains a reader sees in an anchor's text with the domain it really opens.
pub fn check_anchor_mismatch(visible: &str, href: &str, target: &Target, findings: &mut Findings) {
    let shown = domains_in_text(visible);
    if shown.is_empty() {
        return;
    }
    let real = target.domain.as_deref();
    let mismatched: Vec<&String> = shown
        .iter()
        .filter(|domain| Some(domain.as_str()) != real)
        .collect();
    if mismatched.is_empty() {
        return;
    }
    let shown_text = mismatched
        .iter()
        .map(|d| d.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    findings.add(
        "enlace_texto_distinto_destino",
        "El texto del enlace muestra un dominio distinto del destino real",
        "Lo que el lector ve no coincide con la dirección a la que lleva el enlace.",
        RiskLevel::High,
        vec![
            evidence("Texto visible", visible, "local:html_enlace"),
            evidence("Destino real", href, "local:html_enlace"),
            evidence("Dominio mostrado", &shown_text, "local:html_enlace"),
        ],
    );
}

/// Whether two domain strings refer to the same registrable domain.
pub fn same_domain(a: &str, b: &str) -> bool {
    a == b || is_official_host(a, b) || is_official_host(b, a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_urls_and_strips_trailing_punctuation() {
        let urls = find_urls("Entra en https://banco.example.es/login. Gracias");
        assert_eq!(urls.len(), 1);
        assert_eq!(urls[0].raw, "https://banco.example.es/login");
    }

    #[test]
    fn bare_domains_require_a_known_suffix() {
        let text = "Visita banco-seguridad.xyz o revisa report.pdf";
        let urls = find_urls(text);
        let bare = find_bare_domains(text, &urls);
        assert!(
            bare.contains(&"banco-seguridad.xyz".to_string()),
            "{bare:?}"
        );
        assert!(!bare.iter().any(|d| d.ends_with(".pdf")), "{bare:?}");
    }

    #[test]
    fn registrable_domain_uses_public_suffix_list() {
        assert_eq!(
            registrable("www.banco.co.uk").as_deref(),
            Some("banco.co.uk")
        );
        assert_eq!(registrable("192.168.0.1").as_deref(), Some("192.168.0.1"));
    }

    #[test]
    fn flags_ip_userinfo_and_shortener() {
        let mut findings = Findings::default();
        let target = target_from_url("http://user@192.168.10.5:8080/x");
        check_target(
            "http://user@192.168.10.5:8080/x",
            LinkOrigin::Text,
            &target,
            &mut findings,
        );
        let kinds: Vec<String> = findings
            .into_indicators()
            .into_iter()
            .map(|i| i.kind)
            .collect();
        assert!(kinds.contains(&"url_credenciales_en_url".to_string()));
        assert!(kinds.contains(&"url_ip_literal".to_string()));
        assert!(kinds.contains(&"url_puerto_no_estandar".to_string()));
    }

    #[test]
    fn anchor_text_mismatch_is_detected() {
        let mut findings = Findings::default();
        let href = "https://evil-login.xyz/abc";
        let target = target_from_url(href);
        check_anchor_mismatch("www.bbva.es", href, &target, &mut findings);
        assert!(findings.has("enlace_texto_distinto_destino"));

        let mut ok = Findings::default();
        let target = target_from_url("https://www.bbva.es/inicio");
        check_anchor_mismatch("bbva.es", "https://www.bbva.es/inicio", &target, &mut ok);
        assert!(!ok.has("enlace_texto_distinto_destino"));
    }
}
