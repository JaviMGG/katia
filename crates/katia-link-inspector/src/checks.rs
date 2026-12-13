//! Deterministic local rules. Every rule is a fixed condition with a fixed severity. Findings are
//! heuristic by definition: only a reputation source can confirm malice.

use katia_core::{Confidence, Evidence, Indicator, RiskLevel};

use crate::brands::{self, BrandMatch, REDIRECT_PARAMS, SUSPICIOUS_TLDS};
use crate::host::{self, Script};
use crate::normalize::NormalizedUrl;

fn ev(label: &str, value: impl Into<String>, source: &str) -> Evidence {
    Evidence {
        label: label.to_string(),
        value: value.into(),
        source: source.to_string(),
    }
}

/// Orders risk levels (the shared enum does not implement `Ord`).
pub fn risk_rank(level: RiskLevel) -> u8 {
    match level {
        RiskLevel::Unknown => 0,
        RiskLevel::Low => 1,
        RiskLevel::Medium => 2,
        RiskLevel::High => 3,
        RiskLevel::Critical => 4,
    }
}

/// Collects indicators with stable, sequential identifiers.
#[derive(Default)]
struct Findings {
    items: Vec<Indicator>,
}

impl Findings {
    fn add(
        &mut self,
        kind: &str,
        severity: RiskLevel,
        title: &str,
        detail: impl Into<String>,
        evidence: Vec<Evidence>,
    ) {
        self.items.push(Indicator {
            id: format!("{kind}-{}", self.items.len() + 1),
            kind: kind.to_string(),
            title: title.to_string(),
            detail: detail.into(),
            severity,
            confidence: Confidence::Heuristic,
            evidence,
        });
    }
}

/// Runs every local rule. `input` is the trimmed text the user typed.
pub fn run_local_rules(normalized: &NormalizedUrl) -> Vec<Indicator> {
    let mut f = Findings::default();
    check_scheme(normalized, &mut f);
    check_userinfo(normalized, &mut f);
    if let Some(host) = normalized.host_ascii.as_deref() {
        check_host(normalized, host, &mut f);
    }
    check_port(normalized, &mut f);
    check_path_and_query(normalized, &mut f);
    check_characters(&normalized.input, &mut f);
    check_length(&normalized.input, &mut f);
    f.items
}

fn check_scheme(n: &NormalizedUrl, f: &mut Findings) {
    let source = "local:scheme";
    match n.scheme.as_str() {
        "http" => f.add(
            "scheme_insecure",
            RiskLevel::Low,
            "Conexión sin cifrar (http)",
            "El tráfico no está cifrado. Quien esté en la misma red puede leerlo o modificarlo.",
            vec![ev("Esquema", "http", source)],
        ),
        "https" => {}
        "javascript" | "vbscript" | "data" | "file" => f.add(
            "scheme_executable",
            RiskLevel::High,
            "Esquema que ejecuta código o accede a archivos locales",
            format!("El esquema `{}:` no es una dirección web. Nunca se debe abrir desde un mensaje o un código QR.", n.scheme),
            vec![ev("Esquema", n.scheme.clone(), source)],
        ),
        "intent" | "market" | "blob" => f.add(
            "scheme_app_launch",
            RiskLevel::Medium,
            "Esquema que abre aplicaciones o contenido en memoria",
            format!("El esquema `{}:` puede lanzar una aplicación instalada en el dispositivo.", n.scheme),
            vec![ev("Esquema", n.scheme.clone(), source)],
        ),
        "ftp" | "ws" | "wss" => f.add(
            "scheme_uncommon",
            RiskLevel::Low,
            "Esquema poco habitual para navegar",
            format!("El esquema `{}:` no es el habitual para enlaces web.", n.scheme),
            vec![ev("Esquema", n.scheme.clone(), source)],
        ),
        "mailto" | "tel" | "sms" => {}
        other => f.add(
            "scheme_non_web",
            RiskLevel::Medium,
            "Esquema no web",
            format!("El esquema `{other}:` no corresponde a una página web estándar."),
            vec![ev("Esquema", other, source)],
        ),
    }
}

fn check_userinfo(n: &NormalizedUrl, f: &mut Findings) {
    if !n.has_userinfo {
        return;
    }
    let real_host = n.raw_host.clone().unwrap_or_default();
    f.add(
        "userinfo_in_url",
        RiskLevel::High,
        "Texto antes de @ en la URL",
        "La URL incluye información de usuario antes del @. Este truco se usa para mostrar un nombre de dominio conocido mientras el enlace lleva a otro host.",
        vec![ev("Host real", real_host, "local:url_parser")],
    );
}

fn check_host(n: &NormalizedUrl, host: &str, f: &mut Findings) {
    let raw_host = n.raw_host.as_deref().unwrap_or(host);
    let source = "local:host";

    if raw_host.contains('%') {
        f.add(
            "host_percent_encoded",
            RiskLevel::High,
            "Host con codificación porcentual",
            "El nombre de host contiene secuencias %XX. Los navegadores lo decodifican, lo que oculta el destino real a simple vista.",
            vec![ev("Host escrito", raw_host, source)],
        );
    }

    if let Some((ip, form)) = host::parse_ip_literal(raw_host) {
        let class = host::classify_ip(ip);
        let severity = if class.is_blocked() {
            RiskLevel::High
        } else {
            RiskLevel::Medium
        };
        f.add(
            "ip_as_hostname",
            severity,
            "Dirección IP en lugar de nombre de dominio",
            format!(
                "El destino es una IP escrita en {} ({}). Los sitios legítimos suelen usar nombres de dominio.",
                form.describe(),
                class.describe()
            ),
            vec![
                ev("Escritura", raw_host, source),
                ev("Forma", format!("{form:?}").to_lowercase(), source),
                ev("Dirección", ip.to_string(), source),
                ev("Clase", format!("{class:?}").to_lowercase(), source),
            ],
        );
        return;
    }

    let ascii_labels: Vec<&str> = host.split('.').collect();
    let unicode_host = n.host_unicode.clone().unwrap_or_else(|| host.to_string());
    let unicode_labels: Vec<String> = unicode_host.split('.').map(str::to_string).collect();

    let internal_name = ascii_labels.len() == 1
        || [
            ".localhost",
            ".local",
            ".internal",
            ".lan",
            ".home.arpa",
            ".localdomain",
        ]
        .iter()
        .any(|suffix| host.ends_with(suffix))
        || host == "localhost";
    if internal_name {
        f.add(
            "internal_host_name",
            RiskLevel::Medium,
            "Nombre de host interno o sin dominio público",
            "El nombre no pertenece al DNS público. Solo resuelve dentro de una red local.",
            vec![ev("Host", host, source)],
        );
    }

    let has_non_ascii = !raw_host.is_ascii();
    let has_punycode = ascii_labels.iter().any(|l| l.starts_with("xn--"));
    if has_non_ascii || has_punycode {
        f.add(
            "idn_host",
            RiskLevel::Medium,
            "Dominio internacionalizado (IDN)",
            "El dominio usa caracteres no ASCII. Compara la forma visible con la forma técnica (punycode) antes de confiar en él.",
            vec![
                ev("Visible", unicode_host.clone(), source),
                ev("Técnico", host, source),
            ],
        );
    }

    for label in &unicode_labels {
        let scripts = host::scripts_in(label);
        let letter_scripts: Vec<Script> = scripts;
        if letter_scripts.len() >= 2 {
            f.add(
                "mixed_script_label",
                RiskLevel::High,
                "Posible homógrafo: alfabetos mezclados",
                "Una misma palabra del dominio mezcla letras de alfabetos distintos. Es una técnica habitual para imitar dominios conocidos.",
                vec![ev("Etiqueta", label.clone(), source)],
            );
        } else if !label.is_ascii()
            && host::skeleton(label).is_ascii()
            && label.chars().any(|c| c.is_alphabetic())
        {
            f.add(
                "lookalike_letters",
                RiskLevel::Medium,
                "Letras que imitan caracteres latinos",
                "La etiqueta usa letras no latinas que se parecen a letras latinas. Puede ser legítima; verifícala con cuidado.",
                vec![
                    ev("Etiqueta", label.clone(), source),
                    ev("Equivalente latino", host::skeleton(label), source),
                ],
            );
        }
    }

    let registrable = host::registrable_domain(host);
    let registrable_labels = registrable.as_deref().map_or(0, |r| r.split('.').count());
    let subdomain_count = ascii_labels.len().saturating_sub(registrable_labels);
    if subdomain_count >= 4 {
        f.add(
            "excessive_subdomains",
            RiskLevel::Medium,
            "Demasiados subdominios",
            format!("El host tiene {subdomain_count} niveles por encima del dominio registrable. Es un patrón común en enlaces engañosos."),
            vec![
                ev("Host", host, source),
                ev("Dominio registrable", registrable.clone().unwrap_or_default(), source),
            ],
        );
    }

    if brands::is_shortener(host) {
        f.add(
            "url_shortener",
            RiskLevel::Medium,
            "Acortador de enlaces",
            "El destino real no se ve hasta resolver el acortador. Conviene comprobarlo con una herramienta de expansión antes de abrirlo.",
            vec![ev("Acortador", host, source)],
        );
    }

    if let Some(tld) = ascii_labels.last()
        && SUSPICIOUS_TLDS.contains(tld)
    {
        f.add(
                "suspicious_tld",
                RiskLevel::Low,
                "Extensión de dominio con uso frecuente en campañas",
                format!("La extensión `.{tld}` aparece con frecuencia en dominios maliciosos. Es solo una señal débil: muchos sitios legítimos la usan."),
                vec![ev("Extensión", format!(".{tld}"), source)],
            );
    }

    if let Some(reg) = registrable.as_deref() {
        let sld = reg.split('.').next().unwrap_or(reg);
        if sld.matches('-').count() >= 3 {
            f.add(
                "many_hyphens",
                RiskLevel::Low,
                "Muchos guiones en el dominio",
                "El nombre del dominio tiene varios guiones. Es una señal débil que suele aparecer en dominios creados para imitar a otros.",
                vec![ev("Dominio registrable", reg, source)],
            );
        }
    }

    for hit in brands::brand_hits(host, &unicode_labels, registrable.as_deref()) {
        let (title, severity, detail) = match hit.how {
            BrandMatch::ExactInRegistrable => (
                "Nombre de marca en un dominio no oficial",
                RiskLevel::High,
                format!(
                    "El dominio registrable usa exactamente el nombre `{}`, pero no es un dominio oficial conocido.",
                    hit.brand
                ),
            ),
            BrandMatch::ConfusableInRegistrable => (
                "Dominio que imita una marca conocida",
                RiskLevel::High,
                format!(
                    "La etiqueta `{}` se parece a la marca `{}` mediante caracteres sustituidos (por ejemplo 0 por o, 1 por l o letras de otro alfabeto).",
                    hit.label, hit.brand
                ),
            ),
            BrandMatch::ContainsInRegistrable => (
                "Dominio que contiene una marca conocida",
                RiskLevel::High,
                format!(
                    "El dominio registrable contiene el nombre de la marca `{}` y no es un dominio oficial. Puede ser legítimo en servicios de terceros; compruébalo.",
                    hit.brand
                ),
            ),
            BrandMatch::SimilarInRegistrable { distance } => (
                "Dominio parecido a una marca conocida",
                if distance <= 1 {
                    RiskLevel::High
                } else {
                    RiskLevel::Medium
                },
                format!(
                    "La etiqueta `{}` está a {distance} edición(es) de la marca `{}`. Es un patrón de suplantación por errores tipográficos.",
                    hit.label, hit.brand
                ),
            ),
            BrandMatch::InSubdomain => (
                "Nombre de marca en un subdominio",
                RiskLevel::High,
                format!(
                    "Un subdominio menciona la marca `{}`, pero el dominio registrable no es oficial. Es una técnica típica de suplantación.",
                    hit.brand
                ),
            ),
        };
        f.add(
            "brand_lookalike",
            severity,
            title,
            detail,
            vec![
                ev("Etiqueta", hit.label.clone(), "local:brands"),
                ev("Marca de referencia", hit.brand, "local:brands"),
                ev("Host", host, source),
            ],
        );
    }
}

fn check_port(n: &NormalizedUrl, f: &mut Findings) {
    if let Some(port) = n.port
        && port != 80
        && port != 443
    {
        f.add(
            "nonstandard_port",
            RiskLevel::Low,
            "Puerto no estándar",
            format!(
                "La URL usa el puerto {port}. Los servicios web públicos suelen usar 80 o 443."
            ),
            vec![ev("Puerto", port.to_string(), "local:url_parser")],
        );
    }
}

fn check_path_and_query(n: &NormalizedUrl, f: &mut Findings) {
    let lower_input = n.input.to_ascii_lowercase();
    if has_escape_of(&lower_input, "%25") {
        f.add(
            "double_encoding",
            RiskLevel::Medium,
            "Codificación doble (%25)",
            "La URL contiene un `%25`, lo que suele indicar que un carácter se codificó dos veces para ocultar su significado.",
            vec![ev("Secuencia", "%25", "local:encoding")],
        );
    }
    let path_lower = n.path.to_ascii_lowercase();
    let encoded_traversal = ["%2e", "%2f", "%5c"]
        .iter()
        .filter(|seq| path_lower.contains(*seq))
        .copied()
        .collect::<Vec<_>>();
    if !encoded_traversal.is_empty() {
        f.add(
            "encoded_path_separators",
            RiskLevel::Medium,
            "Puntos o separadores codificados en la ruta",
            "La ruta contiene `%2e`, `%2f` o `%5c`, usados para evadir filtros de ruta o recorrer directorios.",
            vec![ev("Secuencias", encoded_traversal.join(", "), "local:encoding")],
        );
    }

    let alnum_escapes = count_alnum_escapes(&n.input);
    if alnum_escapes >= 2 {
        f.add(
            "obfuscated_characters",
            RiskLevel::Low,
            "Letras o cifras codificadas sin necesidad",
            "Hay caracteres alfanuméricos escritos como %XX. No cambia el destino, pero se usa para ocultar palabras a filtros y a la lectura.",
            vec![ev("Caracteres", alnum_escapes.to_string(), "local:encoding")],
        );
    }

    if let Some(query) = n.parsed.query() {
        let _ = query;
        for (key, value) in n.parsed.query_pairs() {
            let key_lower = key.to_ascii_lowercase();
            if !REDIRECT_PARAMS.contains(&key_lower.as_str()) {
                continue;
            }
            if let Ok(nested) = url::Url::parse(&value)
                && matches!(nested.scheme(), "http" | "https")
            {
                f.add(
                        "redirect_parameter",
                        RiskLevel::Medium,
                        "Parámetro que apunta a otra URL",
                        "La URL contiene un parámetro de redirección con otra dirección web. Los atacantes usan redirecciones abiertas para aparentar confianza.",
                        vec![
                            ev("Parámetro", key.to_string(), "local:query"),
                            ev("Destino anidado", nested.host_str().unwrap_or_default(), "local:query"),
                        ],
                    );
                break;
            }
        }
    }

    let haystack =
        format!("{} {}", n.path, n.query.clone().unwrap_or_default()).to_ascii_lowercase();
    let login_words = [
        "login",
        "signin",
        "sign-in",
        "password",
        "contrase",
        "verify",
        "verif",
        "account",
        "cuenta",
        "banca",
        "bank",
        "secure",
        "seguridad",
    ];
    if n.scheme == "http" && login_words.iter().any(|w| haystack.contains(w)) {
        f.add(
            "insecure_sensitive_path",
            RiskLevel::Medium,
            "Ruta de acceso o verificación sin cifrar",
            "La ruta o la consulta sugiere un formulario de acceso o verificación, pero la conexión es http. Cualquier dato introducido viajaría sin cifrar.",
            vec![ev("Ruta", n.path.clone(), "local:path")],
        );
    } else if login_words.iter().any(|w| haystack.contains(w)) {
        f.add(
            "account_words_in_url",
            RiskLevel::Low,
            "Palabras de cuenta o verificación en la URL",
            "La ruta o la consulta usa palabras habituales en phishing (acceso, cuenta, verificación). Es una señal débil.",
            vec![ev("Ruta", n.path.clone(), "local:path")],
        );
    }
}

fn has_escape_of(lower: &str, escape: &str) -> bool {
    lower.match_indices(escape).any(|(index, _)| {
        lower
            .get(index + escape.len()..index + escape.len() + 2)
            .is_some_and(|hex| hex.chars().all(|c| c.is_ascii_hexdigit()))
    })
}

/// Counts `%XX` escapes that decode to an ASCII letter or digit.
fn count_alnum_escapes(input: &str) -> usize {
    let bytes = input.as_bytes();
    let mut count = 0;
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'%' {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
                && let Ok(value) = u8::from_str_radix(hex, 16)
                && value.is_ascii_alphanumeric()
            {
                count += 1;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    count
}

fn check_characters(input: &str, f: &mut Findings) {
    let invisible: Vec<String> = input
        .chars()
        .filter(|c| is_invisible(*c))
        .map(|c| format!("U+{:04X}", u32::from(c)))
        .collect();
    if !invisible.is_empty() {
        f.add(
            "invisible_characters",
            RiskLevel::High,
            "Caracteres invisibles o de control de sentido",
            "La URL contiene caracteres que no se ven (control de dirección del texto, espacios de ancho cero o similares). Pueden ocultar el destino real.",
            vec![ev("Código", invisible.join(", "), "local:chars")],
        );
    }
    if input.contains('\\') {
        f.add(
            "backslash",
            RiskLevel::Medium,
            "Barra invertida en la URL",
            "Los navegadores tratan `\\` como `/` en la mayoría de esquemas. Se usa para confundir a quien lee la URL.",
            vec![ev("Carácter", "\\", "local:chars")],
        );
    }
    if input.chars().any(char::is_whitespace) {
        f.add(
            "whitespace_in_url",
            RiskLevel::Low,
            "Espacios dentro de la URL",
            "La URL contiene espacios. Puede ser un error al copiarla o un intento de ocultar parte del texto.",
            vec![ev("Caracteres", "espacio", "local:chars")],
        );
    }
    let unusual: Vec<char> = input
        .chars()
        .filter(|c| matches!(c, '"' | '\'' | '<' | '>' | '|' | '^' | '`' | '{' | '}'))
        .collect();
    if !unusual.is_empty() {
        f.add(
            "unusual_characters",
            RiskLevel::Low,
            "Caracteres no habituales en URLs",
            "La URL contiene caracteres que no suelen aparecer en enlaces válidos.",
            vec![ev(
                "Caracteres",
                unusual.iter().collect::<String>(),
                "local:chars",
            )],
        );
    }
}

/// Bidirectional controls, zero-width characters, byte order marks and C0/C1 controls.
pub fn is_invisible(c: char) -> bool {
    let code = u32::from(c);
    matches!(code,
        0x202A..=0x202E | 0x2066..=0x2069 | 0x200B..=0x200F | 0x2060..=0x2064 | 0xFEFF | 0x00AD)
        || (c.is_control() && !c.is_whitespace())
}

fn check_length(input: &str, f: &mut Findings) {
    let length = input.chars().count();
    if length >= 2000 {
        f.add(
            "very_long_url",
            RiskLevel::Medium,
            "URL muy larga",
            format!("La URL tiene {length} caracteres. Las URLs de este tamaño suelen ocultar parámetros o redirecciones."),
            vec![ev("Longitud", length.to_string(), "local:length")],
        );
    } else if length >= 500 {
        f.add(
            "long_url",
            RiskLevel::Low,
            "URL larga",
            format!("La URL tiene {length} caracteres. Es una señal débil."),
            vec![ev("Longitud", length.to_string(), "local:length")],
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::normalize::normalize;

    fn kinds(input: &str) -> Vec<String> {
        let n = normalize(input).expect("normalizes");
        run_local_rules(&n).into_iter().map(|i| i.kind).collect()
    }

    fn severity_of(input: &str, kind: &str) -> Option<RiskLevel> {
        let n = normalize(input).expect("normalizes");
        run_local_rules(&n)
            .into_iter()
            .find(|i| i.kind == kind)
            .map(|i| i.severity)
    }

    #[test]
    fn plain_official_https_link_has_no_indicators() {
        assert!(kinds("https://www.google.com/search?q=rust").is_empty());
        assert!(kinds("https://accounts.google.com/").is_empty());
    }

    #[test]
    fn ip_hostnames_in_all_notations_are_flagged() {
        assert_eq!(
            severity_of("http://0x7f000001/", "ip_as_hostname"),
            Some(RiskLevel::High)
        );
        assert_eq!(
            severity_of("http://2130706433/", "ip_as_hostname"),
            Some(RiskLevel::High)
        );
        assert_eq!(
            severity_of("http://8.8.8.8/", "ip_as_hostname"),
            Some(RiskLevel::Medium)
        );
        assert_eq!(
            severity_of("http://169.254.169.254/latest/meta-data/", "ip_as_hostname"),
            Some(RiskLevel::High)
        );
        assert_eq!(
            severity_of("http://[::1]:8080/", "ip_as_hostname"),
            Some(RiskLevel::High)
        );
    }

    #[test]
    fn userinfo_trick_is_high() {
        let found = kinds("https://www.paypal.com@203.0.113.9/login");
        assert!(found.contains(&"userinfo_in_url".to_string()));
        assert!(found.contains(&"ip_as_hostname".to_string()));
    }

    #[test]
    fn brand_lookalikes_are_reported_and_official_domains_are_not() {
        assert!(
            kinds("https://paypal.com/signin")
                .iter()
                .all(|k| k != "brand_lookalike")
        );
        assert_eq!(
            severity_of("https://paypa1-secure.example/login", "brand_lookalike"),
            Some(RiskLevel::High)
        );
        assert!(
            kinds("https://paypal.com.verify-account.example/")
                .contains(&"brand_lookalike".to_string())
        );
    }

    #[test]
    fn homograph_with_mixed_scripts_is_high() {
        let n = normalize("https://pаypal.example/").expect("normalizes");
        let found = run_local_rules(&n);
        assert!(
            found
                .iter()
                .any(|i| i.kind == "mixed_script_label" && i.severity == RiskLevel::High)
        );
        assert!(found.iter().any(|i| i.kind == "idn_host"));
    }

    #[test]
    fn scheme_risks_are_graded() {
        assert_eq!(
            severity_of("javascript:alert(1)", "scheme_executable"),
            Some(RiskLevel::High)
        );
        assert_eq!(
            severity_of("file:///etc/passwd", "scheme_executable"),
            Some(RiskLevel::High)
        );
        assert_eq!(
            severity_of("http://example.com", "scheme_insecure"),
            Some(RiskLevel::Low)
        );
    }

    #[test]
    fn excessive_subdomains_and_shorteners() {
        assert!(
            kinds("https://a.b.c.d.example.com/").contains(&"excessive_subdomains".to_string())
        );
        assert!(!kinds("https://a.b.example.com/").contains(&"excessive_subdomains".to_string()));
        assert!(kinds("https://bit.ly/3abc").contains(&"url_shortener".to_string()));
    }

    #[test]
    fn invisible_and_backslash_characters_are_detected() {
        let with_rlo = format!("https://example.com/{}exe", '\u{202E}');
        assert!(kinds(&with_rlo).contains(&"invisible_characters".to_string()));
        assert!(kinds("https://example.com\\@evil.example/").contains(&"backslash".to_string()));
    }

    #[test]
    fn encoding_tricks_are_detected() {
        assert!(
            kinds("https://example.com/%2e%2e%2fsecret")
                .contains(&"encoded_path_separators".to_string())
        );
        assert!(kinds("https://example.com/a%2541").contains(&"double_encoding".to_string()));
        assert!(
            kinds("https://example.com/%61%64%6d%69%6e")
                .contains(&"obfuscated_characters".to_string())
        );
    }

    #[test]
    fn nested_redirect_targets_are_reported() {
        let found = kinds("https://example.com/out?next=https%3A%2F%2Fevil.example%2F");
        assert!(found.contains(&"redirect_parameter".to_string()));
    }

    #[test]
    fn insecure_login_path_is_medium() {
        assert_eq!(
            severity_of("http://example.com/login", "insecure_sensitive_path"),
            Some(RiskLevel::Medium)
        );
    }

    #[test]
    fn host_percent_encoding_is_high() {
        assert_eq!(
            severity_of("https://%70aypal.com/", "host_percent_encoded"),
            Some(RiskLevel::High)
        );
    }
}
