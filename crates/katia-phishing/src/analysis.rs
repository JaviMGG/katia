//! Orchestrator: builds the material from the input, runs every deterministic check and
//! assembles the [`PhishingReport`]. Pure computation: no I/O, no network, no persistence.

use std::collections::BTreeMap;

use katia_core::{AnalysisResult, Evidence, KatiaError, KatiaResult, RiskLevel, Verdict};

use crate::assess::{self, RecommendationContext};
use crate::brands::{ARCHIVE_EXTENSIONS, EXECUTABLE_EXTENSIONS, MACRO_EXTENSIONS};
use crate::eml::{self, ParsedMessage, sha256_hex};
use crate::findings::{Findings, MAX_EVIDENCE_PER_INDICATOR, evidence};
use crate::headers::{self, RawHeader};
use crate::html::{self, Anchor, HtmlView};
use crate::lexicon::{self, ALL_CATEGORIES, Category, Hit};
use crate::links::{self, Target};
use crate::model::{
    AttachmentInfo, AuthCheck, DomainCount, ExtractedLink, InputKind, InputSource, LinkOrigin,
    PhishingReport, SenderSummary,
};
use crate::sender::{self, SenderInput};
use crate::text::{excerpt, fold};

/// Maximum size of pasted text, in bytes.
pub const MAX_PASTED_BYTES: usize = 512 * 1024;
/// Maximum size of a message (EML or headers), in bytes.
pub const MAX_MESSAGE_BYTES: usize = 25 * 1024 * 1024;
/// Characters of body text that the lexicon scans. Longer bodies are truncated.
pub const MAX_LEXICON_CHARS: usize = 256_000;
/// Links returned in the report. Checks still run on every link.
const MAX_REPORTED_LINKS: usize = 200;
/// Remote resources listed as evidence.
const MAX_RESOURCE_EVIDENCE: usize = 6;

/// Everything the checks read from the input.
struct Material {
    /// Text scanned for lexicon hits and plain URLs: body, subject and visible HTML text.
    text: String,
    text_analyzed: bool,
    body_truncated: bool,
    anchors: Vec<Anchor>,
    resources: Vec<String>,
    password_form: bool,
    form_actions: Vec<String>,
    headers: Vec<RawHeader>,
    sender: Option<SenderInput>,
    attachments: Vec<AttachmentInfo>,
    has_headers: bool,
}

fn material_from_text(kind: InputKind, text: &str) -> Material {
    let mut material = Material {
        text: text.to_string(),
        text_analyzed: kind != InputKind::Url,
        body_truncated: false,
        anchors: Vec::new(),
        resources: Vec::new(),
        password_form: false,
        form_actions: Vec::new(),
        headers: Vec::new(),
        sender: None,
        attachments: Vec::new(),
        has_headers: false,
    };
    if kind != InputKind::Url && html::looks_like_html(text) {
        apply_html(&mut material, html::parse(text));
    }
    material
}

fn apply_html(material: &mut Material, view: HtmlView) {
    material.text.push('\n');
    material.text.push_str(&view.visible_text);
    material.anchors.extend(view.anchors);
    material.resources.extend(view.resources);
    material.password_form |= view.password_form;
    material.form_actions.extend(view.form_actions);
}

fn material_from_message(raw: &[u8]) -> KatiaResult<Material> {
    let parsed: ParsedMessage = eml::parse(raw).ok_or_else(|| {
        KatiaError::InvalidInput("no se puede interpretar el contenido como mensaje".into())
    })?;
    let as_text = String::from_utf8_lossy(raw);
    let headers = headers::parse_block(headers::split_head(&as_text));

    let return_path = headers::get(&headers, "return-path")
        .and_then(|value| {
            value
                .split('<')
                .nth(1)
                .and_then(|rest| rest.split('>').next())
                .map(str::to_string)
                .or_else(|| value.contains('@').then(|| value.to_string()))
        })
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let dkim_domain =
        headers::get(&headers, "dkim-signature").and_then(headers::dkim_signing_domain);

    let mut text = String::new();
    if let Some(subject) = &parsed.subject {
        text.push_str(subject);
        text.push('\n');
    }
    text.push_str(&parsed.text_body);

    let sender = parsed.from_address.as_ref().map(|address| SenderInput {
        display_name: parsed.from_name.clone(),
        from_address: Some(address.clone()),
        reply_to: parsed.reply_to.clone(),
        return_path,
        dkim_domain,
    });

    let mut material = Material {
        text,
        text_analyzed: true,
        body_truncated: false,
        anchors: Vec::new(),
        resources: Vec::new(),
        password_form: false,
        form_actions: Vec::new(),
        headers,
        sender,
        attachments: parsed.attachments,
        has_headers: true,
    };
    if let Some(html_body) = &parsed.html_body {
        apply_html(&mut material, html::parse(html_body));
    }
    Ok(material)
}

/// Runs the full analysis. Pasted text is limited to [`MAX_PASTED_BYTES`] and messages to
/// [`MAX_MESSAGE_BYTES`]. Returns `NotAnalyzed` results (not errors) for inputs without checkable content.
pub fn analyze(
    kind: InputKind,
    source: InputSource,
    content: &[u8],
) -> KatiaResult<PhishingReport> {
    if content.is_empty() {
        return Err(KatiaError::InvalidInput("el contenido está vacío".into()));
    }
    let limit = if kind.is_message() {
        MAX_MESSAGE_BYTES
    } else {
        MAX_PASTED_BYTES
    };
    if content.len() > limit {
        return Err(KatiaError::FileTooLarge {
            max_bytes: u64::try_from(limit).unwrap_or(u64::MAX),
        });
    }
    let tool = match source {
        InputSource::Pasted => "phishing_analyze_text",
        InputSource::GrantedFile => "phishing_analyze_file",
    };

    let mut material = if kind.is_message() {
        material_from_message(content)?
    } else {
        material_from_text(kind, &String::from_utf8_lossy(content))
    };
    material.body_truncated = material.text.chars().count() > MAX_LEXICON_CHARS;

    let mut findings = Findings::default();

    // Links: anchors first (they carry visible text), then plain URLs, then bare domains.
    let mut links: Vec<(ExtractedLink, Target)> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for anchor in &material.anchors {
        let target = links::target_from_url(&anchor.href);
        let key = anchor.href.to_ascii_lowercase();
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        let visible = (!anchor.text.is_empty()).then(|| anchor.text.clone());
        links::check_target(&anchor.href, LinkOrigin::HtmlAnchor, &target, &mut findings);
        if let Some(visible_text) = &visible {
            links::check_anchor_mismatch(visible_text, &anchor.href, &target, &mut findings);
        }
        let record = links::link_record(&anchor.href, LinkOrigin::HtmlAnchor, &target, visible);
        links.push((record, target));
    }

    let urls = links::find_urls(&material.text);
    for url in &urls {
        let key = url.raw.to_ascii_lowercase();
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        let target = links::target_from_url(&url.raw);
        links::check_target(&url.raw, LinkOrigin::Text, &target, &mut findings);
        let record = links::link_record(&url.raw, LinkOrigin::Text, &target, None);
        links.push((record, target));
    }

    for domain in links::find_bare_domains(&material.text, &urls) {
        let already_listed = links.iter().any(|(record, _)| {
            record.host.as_deref() == Some(domain.as_str()) || record.url == domain
        });
        if already_listed {
            continue;
        }
        let target = links::target_from_domain(&domain);
        links::check_target(&domain, LinkOrigin::BareDomain, &target, &mut findings);
        let record = links::link_record(&domain, LinkOrigin::BareDomain, &target, None);
        links.push((record, target));
    }

    // HTML: remote resources (listed, never loaded) and password forms.
    if !material.resources.is_empty() {
        let evidence_items: Vec<Evidence> = material
            .resources
            .iter()
            .take(MAX_RESOURCE_EVIDENCE)
            .map(|resource| evidence("Recurso", resource, "local:html_recurso"))
            .collect();
        findings.add(
            "recursos_remotos_html",
            "HTML con recursos remotos",
            "El mensaje referencia imágenes, scripts o estilos externos. KATIA no los ha cargado; al abrir el mensaje en un cliente, esas peticiones pueden confirmar que la dirección está activa.",
            RiskLevel::Low,
            evidence_items,
        );
    }
    if material.password_form {
        let actions: Vec<Evidence> = if material.form_actions.is_empty() {
            vec![evidence(
                "Formulario",
                "(sin destino declarado)",
                "local:html_formulario",
            )]
        } else {
            material
                .form_actions
                .iter()
                .map(|action| evidence("Destino del formulario", action, "local:html_formulario"))
                .collect()
        };
        findings.add(
            "formulario_contrasena_html",
            "Formulario de contraseña incrustado en el mensaje",
            "El HTML contiene un formulario que pide contraseña. Los mensajes legítimos no suelen incluir formularios de acceso.",
            RiskLevel::High,
            actions,
        );
    }

    // Lexicon over the scanned text.
    let mut categories: Vec<Category> = Vec::new();
    if material.text_analyzed && !material.text.trim().is_empty() {
        let window: String = material.text.chars().take(MAX_LEXICON_CHARS).collect();
        let chars: Vec<char> = window.chars().collect();
        let hits: Vec<Hit> = lexicon::scan(&fold(&window), &chars);
        for category in ALL_CATEGORIES {
            let category_hits: Vec<&Hit> =
                hits.iter().filter(|hit| hit.category == category).collect();
            if category_hits.is_empty() {
                continue;
            }
            categories.push(category);
            let severity = match category_hits.len() {
                1 => RiskLevel::Low,
                2 | 3 => RiskLevel::Medium,
                _ => RiskLevel::High,
            };
            let evidence_items: Vec<Evidence> = category_hits
                .iter()
                .take(MAX_EVIDENCE_PER_INDICATOR)
                .map(|hit| {
                    evidence(
                        &format!("Coincidencia: {}", hit.keyword),
                        &excerpt(&chars, hit.start, hit.end),
                        "local:lexico",
                    )
                })
                .collect();
            findings.add(
                category.kind(),
                category.title(),
                category.detail(),
                severity,
                evidence_items,
            );
        }
        let has = |c: Category| categories.contains(&c);
        let combined = (has(Category::Credentials)
            && (has(Category::Urgency) || has(Category::CallToAction) || has(Category::Threat)))
            || (has(Category::Payment)
                && (has(Category::Urgency)
                    || has(Category::FraudNarrative)
                    || has(Category::Threat)));
        if combined {
            let names: Vec<&str> = categories.iter().map(|c| c.title()).collect();
            findings.add(
                "combinacion_patron_fraude",
                "Combinación de patrones típicos de fraude",
                "Aparecen a la vez varias categorías que suelen acompañar a las estafas (por ejemplo, urgencia y petición de datos).",
                RiskLevel::High,
                vec![evidence("Categorías", &names.join(", "), "local:lexico")],
            );
        }
    }

    // Attachments: described and hashed, never opened.
    for attachment in &material.attachments {
        check_attachment(attachment, &mut findings);
    }

    // Headers and sender.
    let mut auth: Vec<AuthCheck> = Vec::new();
    let mut hop_count = 0u32;
    if material.has_headers {
        auth = headers::evaluate_auth(&material.headers, &mut findings);
        let hops = headers::received_hops(&material.headers);
        headers::check_hop_order(&hops, &mut findings);
        hop_count = u32::try_from(hops.len()).unwrap_or(u32::MAX);
    }
    let link_domains: Vec<String> = links
        .iter()
        .filter_map(|(record, _)| record.domain.clone())
        .collect();
    if let Some(input) = &material.sender {
        sender::check(input, &link_domains, &mut findings);
    }

    // Domains found, with occurrences.
    let mut domain_counts: BTreeMap<String, u32> = BTreeMap::new();
    for domain in &link_domains {
        *domain_counts.entry(domain.clone()).or_insert(0) += 1;
    }
    if let Some(domain) = material
        .sender
        .as_ref()
        .and_then(|input| input.from_address.as_deref())
        .and_then(sender::host_of)
        .as_deref()
        .and_then(links::registrable)
    {
        *domain_counts.entry(domain).or_insert(0) += 1;
    }
    let mut domains: Vec<DomainCount> = domain_counts
        .into_iter()
        .map(|(domain, occurrences)| DomainCount {
            domain,
            occurrences,
        })
        .collect();
    domains.sort_by(|a, b| {
        b.occurrences
            .cmp(&a.occurrences)
            .then(a.domain.cmp(&b.domain))
    });

    // Verdict and risk. "Analyzed" means something checkable was present.
    let analyzed = match kind {
        InputKind::Url => !links.is_empty(),
        _ => !material.text.trim().is_empty() || !links.is_empty() || material.has_headers,
    };
    let (risk, verdict) = assess::assess(&findings, analyzed);
    let indicators = findings.into_indicators();
    let suspicious = verdict == Verdict::SuspiciousHeuristic;
    let has_risky_attachment = indicators.iter().any(|i| {
        matches!(
            i.kind.as_str(),
            "adjunto_ejecutable" | "adjunto_doble_extension" | "adjunto_macros_office"
        )
    });
    let sender_mismatch = indicators.iter().any(|i| {
        matches!(
            i.kind.as_str(),
            "reply_to_distinto" | "remitente_nombre_enganoso"
        )
    });

    let summary = if analyzed {
        assess::summary(kind, verdict, risk, &indicators)
    } else if kind == InputKind::Url {
        "No se han encontrado URLs en el contenido, así que no hay nada que comprobar.".to_string()
    } else {
        assess::summary(kind, Verdict::NotAnalyzed, risk, &indicators)
    };

    let recommendations = assess::recommendations(&RecommendationContext {
        has_links: !links.is_empty(),
        categories: &categories,
        has_risky_attachment,
        suspicious,
        sender_mismatch,
    });
    let limitations = assess::limitations(kind, material.body_truncated, material.has_headers);

    let mut result = AnalysisResult::new(tool, summary);
    result.risk = risk;
    result.verdict = verdict;
    result.evidence = domains
        .iter()
        .map(|d| evidence("Dominio", &d.domain, "local:dominios"))
        .collect();
    result.indicators = indicators;
    result.limitations = limitations;
    result.recommendations = recommendations;

    let sender_summary = material.sender.as_ref().map(|input| {
        let from_domain = input
            .from_address
            .as_deref()
            .and_then(sender::host_of)
            .as_deref()
            .and_then(links::registrable);
        SenderSummary {
            display_name: input.display_name.clone(),
            from_address: input.from_address.clone(),
            from_domain,
            reply_to: input.reply_to.clone(),
            return_path: input.return_path.clone(),
            dkim_domain: input.dkim_domain.clone(),
            received_hops: hop_count,
        }
    });

    let report_links: Vec<ExtractedLink> = links
        .into_iter()
        .take(MAX_REPORTED_LINKS)
        .map(|(record, _)| record)
        .collect();

    Ok(PhishingReport {
        result,
        input_kind: kind,
        input_sha256: sha256_hex(content),
        input_bytes: u64::try_from(content.len()).unwrap_or(u64::MAX),
        links: report_links,
        domains,
        sender: sender_summary,
        auth,
        attachments: material.attachments,
    })
}

/// Flags risky attachment names. Never opens the attachment.
fn check_attachment(attachment: &AttachmentInfo, findings: &mut Findings) {
    let name = attachment.name.to_ascii_lowercase();
    let parts: Vec<&str> = name.split('.').collect();
    let extension = parts.last().copied().unwrap_or_default();
    let previous = parts
        .len()
        .checked_sub(2)
        .and_then(|i| parts.get(i))
        .copied()
        .unwrap_or_default();
    let source = "local:adjunto";
    let item = |label: &str| evidence(label, &attachment.name, source);
    let hash = evidence("SHA-256", &attachment.sha256, source);

    let document_like = [
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "txt",
    ];
    if parts.len() >= 3
        && EXECUTABLE_EXTENSIONS.contains(&extension)
        && document_like.contains(&previous)
    {
        findings.add(
            "adjunto_doble_extension",
            "Adjunto con doble extensión engañosa",
            "El nombre simula un documento (p. ej. factura.pdf.exe) pero el tipo real es ejecutable.",
            RiskLevel::High,
            vec![item("Adjunto"), hash.clone()],
        );
    }
    if EXECUTABLE_EXTENSIONS.contains(&extension) {
        findings.add(
            "adjunto_ejecutable",
            "Adjunto ejecutable o con contenido activo",
            "El adjunto puede ejecutar código al abrirse. KATIA no lo abre; no lo ejecutes.",
            RiskLevel::High,
            vec![item("Adjunto"), hash.clone()],
        );
    }
    if MACRO_EXTENSIONS.contains(&extension) {
        findings.add(
            "adjunto_macros_office",
            "Documento de Office con macros",
            "Los documentos con macros son un vector habitual de malware. No se ha inspeccionado su contenido.",
            RiskLevel::Medium,
            vec![item("Adjunto"), hash.clone()],
        );
    }
    if matches!(extension, "html" | "htm" | "shtml" | "svg") {
        findings.add(
            "adjunto_html",
            "Adjunto HTML",
            "Los HTML adjuntos suelen contener formularios falsos de acceso. No se ha abierto.",
            RiskLevel::Medium,
            vec![item("Adjunto"), hash.clone()],
        );
    }
    if ARCHIVE_EXTENSIONS.contains(&extension) {
        findings.add(
            "adjunto_comprimido",
            "Adjunto comprimido",
            "Los archivos comprimidos pueden ocultar ejecutables. Su contenido no se ha inspeccionado.",
            RiskLevel::Low,
            vec![item("Adjunto"), hash],
        );
    }
}
