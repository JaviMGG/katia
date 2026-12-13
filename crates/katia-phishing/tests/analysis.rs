//! End-to-end analysis on fixtures generated inside each test. No external samples.

use katia_core::{KatiaError, RiskLevel, Verdict};
use katia_phishing::{AuthState, InputKind, InputSource, analyze};

fn kinds(report: &katia_phishing::PhishingReport) -> Vec<String> {
    report
        .result
        .indicators
        .iter()
        .map(|indicator| indicator.kind.clone())
        .collect()
}

fn run(kind: InputKind, content: &str) -> katia_phishing::PhishingReport {
    analyze(kind, InputSource::Pasted, content.as_bytes()).expect("analysis runs")
}

const PHISHING_EML: &str = concat!(
    "From: \"Soporte BBVA\" <aviso@evil-mail.xyz>\r\n",
    "Reply-To: cobros@otro-dominio.net\r\n",
    "To: victima@ejemplo.es\r\n",
    "Subject: URGENTE: verifica tu cuenta hoy\r\n",
    "Authentication-Results: mx.receiver.example; spf=fail smtp.mailfrom=evil-mail.xyz; dkim=none; dmarc=fail (p=REJECT) header.from=evil-mail.xyz\r\n",
    "Received: from relay.evil-mail.xyz by mx.receiver.example; Mon, 1 Jan 2024 10:00:05 +0000\r\n",
    "MIME-Version: 1.0\r\n",
    "Content-Type: multipart/mixed; boundary=\"frontera\"\r\n",
    "\r\n",
    "--frontera\r\n",
    "Content-Type: text/html; charset=utf-8\r\n",
    "\r\n",
    "<html><body><p>Su contraseña caduca. Pulse <a href=\"https://login.evil-mail.xyz/bbva\">www.bbva.es</a> para confirmar sus datos.</p>\r\n",
    "<form action=\"https://collect.evil-mail.xyz/post\"><input type=\"password\" name=\"p\"></form>\r\n",
    "<img src=\"https://tracker.example.com/px.gif\"></body></html>\r\n",
    "--frontera\r\n",
    "Content-Type: application/octet-stream\r\n",
    "Content-Disposition: attachment; filename=\"factura.pdf.exe\"\r\n",
    "Content-Transfer-Encoding: base64\r\n",
    "\r\n",
    "TVqQAAMAAAAEAAAA\r\n",
    "--frontera--\r\n",
);

#[test]
fn phishing_eml_is_flagged_with_evidence_and_never_confirmed() {
    let report = run(InputKind::Eml, PHISHING_EML);
    assert_eq!(report.result.verdict, Verdict::SuspiciousHeuristic);
    assert!(matches!(
        report.result.risk,
        RiskLevel::High | RiskLevel::Critical
    ));
    assert_ne!(report.result.verdict, Verdict::MaliciousConfirmed);

    let found = kinds(&report);
    for expected in [
        "remitente_nombre_enganoso",
        "reply_to_distinto",
        "autenticacion_dmarc_fallida",
        "autenticacion_spf_fallida",
        "enlace_texto_distinto_destino",
        "formulario_contrasena_html",
        "adjunto_doble_extension",
        "solicitud_credenciales",
        "urgencia_artificial",
        "recursos_remotos_html",
    ] {
        assert!(
            found.iter().any(|k| k == expected),
            "missing {expected}: {found:?}"
        );
    }
    assert!(
        report
            .result
            .indicators
            .iter()
            .all(|i| i.confidence == katia_core::Confidence::Heuristic)
    );

    let sender = report.sender.as_ref().expect("sender present");
    assert_eq!(sender.from_domain.as_deref(), Some("evil-mail.xyz"));
    assert_eq!(sender.received_hops, 1);
    assert!(report.domains.iter().any(|d| d.domain == "evil-mail.xyz"));
    assert_eq!(report.attachments.len(), 1);
    assert_eq!(report.attachments[0].name, "factura.pdf.exe");
    assert_eq!(report.attachments[0].sha256.len(), 64);
    assert!(
        report
            .links
            .iter()
            .any(|l| l.url == "https://login.evil-mail.xyz/bbva")
    );

    let dmarc = report
        .auth
        .iter()
        .find(|a| a.mechanism == "dmarc")
        .expect("dmarc");
    assert_eq!(dmarc.state, AuthState::Fail);
    assert!(
        report
            .result
            .recommendations
            .iter()
            .any(|r| r.contains("adjunto"))
    );
    assert!(
        report
            .result
            .limitations
            .iter()
            .any(|l| l.contains("adjuntos"))
    );
}

#[test]
fn eml_without_authentication_reports_no_information_not_pass() {
    let raw = concat!(
        "From: amigo@ejemplo.es\r\n",
        "Subject: Comida del sábado\r\n",
        "\r\n",
        "¿Quedamos el sábado a comer?\r\n",
    );
    let report = run(InputKind::Eml, raw);
    assert_eq!(report.auth.len(), 3);
    assert!(
        report
            .auth
            .iter()
            .all(|a| a.state == AuthState::NoInformation)
    );
    assert_eq!(report.result.verdict, Verdict::NoKnownDetections);
    assert!(
        report
            .result
            .summary
            .contains("no significa que el contenido sea legítimo")
    );
}

#[test]
fn clean_text_is_not_presented_as_safe() {
    let report = run(
        InputKind::Text,
        "Hola, ¿quedamos mañana a las diez en la biblioteca?",
    );
    assert_eq!(report.result.verdict, Verdict::NoKnownDetections);
    assert_eq!(report.result.risk, RiskLevel::Low);
    assert!(
        report
            .result
            .recommendations
            .iter()
            .any(|r| r.contains("heurístico"))
    );
}

#[test]
fn sms_with_urgency_credentials_and_shortener_is_suspicious() {
    let report = run(
        InputKind::Sms,
        "URGENTE: su cuenta será bloqueada hoy. Confirme sus datos en https://bit.ly/x9Z",
    );
    assert_eq!(report.result.verdict, Verdict::SuspiciousHeuristic);
    let found = kinds(&report);
    assert!(found.contains(&"url_acortador".to_string()));
    assert!(found.contains(&"combinacion_patron_fraude".to_string()));
    assert!(found.contains(&"amenaza_o_coaccion".to_string()));
}

#[test]
fn url_input_detects_ip_credentials_and_brand_lookalike() {
    let report = run(
        InputKind::Url,
        "https://192.168.1.1/login\nhttp://user@paypal.com.evil.xyz/account",
    );
    assert_eq!(report.result.verdict, Verdict::SuspiciousHeuristic);
    assert!(matches!(
        report.result.risk,
        RiskLevel::High | RiskLevel::Critical
    ));
    let found = kinds(&report);
    assert!(found.contains(&"url_ip_literal".to_string()));
    assert!(found.contains(&"url_credenciales_en_url".to_string()));
    assert!(found.contains(&"url_suplantacion_marca".to_string()));
    assert!(report.sender.is_none());
}

#[test]
fn url_input_without_urls_is_not_analyzed() {
    let report = run(InputKind::Url, "no hay enlaces aquí");
    assert_eq!(report.result.verdict, Verdict::NotAnalyzed);
    assert_eq!(report.result.risk, RiskLevel::Unknown);
}

#[test]
fn headers_only_input_is_parsed_and_reports_missing_authentication() {
    let raw = "Received: from a.example by b.example; Mon, 1 Jan 2024 10:00:00 +0000\r\nFrom: \"Hacienda\" <devoluciones@mail.example.net>\r\nSubject: Devolución pendiente\r\n";
    let report = run(InputKind::Headers, raw);
    assert_eq!(report.sender.as_ref().map(|s| s.received_hops), Some(1));
    assert!(
        report
            .auth
            .iter()
            .all(|a| a.state == AuthState::NoInformation)
    );
    assert!(kinds(&report).contains(&"remitente_nombre_enganoso".to_string()));
}

#[test]
fn html_pasted_as_text_uses_anchor_mismatch() {
    let report = run(
        InputKind::Text,
        r#"<p>Revise su cuenta en <a href="http://198.51.100.7/x">www.santander.com</a></p>"#,
    );
    assert_eq!(report.result.verdict, Verdict::SuspiciousHeuristic);
    assert!(kinds(&report).contains(&"enlace_texto_distinto_destino".to_string()));
}

#[test]
fn empty_and_oversized_inputs_are_rejected() {
    assert!(matches!(
        analyze(InputKind::Text, InputSource::Pasted, b""),
        Err(KatiaError::InvalidInput(_))
    ));
    let big = vec![b'a'; katia_phishing::MAX_PASTED_BYTES + 1];
    assert!(matches!(
        analyze(InputKind::Text, InputSource::Pasted, &big),
        Err(KatiaError::FileTooLarge { .. })
    ));
}

#[test]
fn report_round_trips_through_json() {
    let report = run(
        InputKind::Sms,
        "Gana un premio: haga clic en https://premio.example.xyz",
    );
    let json = serde_json::to_string(&report).expect("serialize");
    let back: katia_phishing::PhishingReport = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(back, report);
    assert_eq!(report.result.tool, "phishing_analyze_text");
}

#[test]
fn descriptors_declare_permissions_for_file_inputs() {
    let descriptors = katia_phishing::tool_descriptors();
    let file = descriptors
        .iter()
        .find(|d| d.name == "phishing_analyze_file")
        .expect("file tool");
    assert_eq!(
        file.permissions,
        vec![katia_core::permissions::Permission::ReadGrantedFile]
    );
    let text = descriptors
        .iter()
        .find(|d| d.name == "phishing_analyze_text")
        .expect("text tool");
    assert!(text.permissions.is_empty());
    assert!(!text.needs_internet);
}
