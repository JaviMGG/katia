//! Orientative risk scale, verdict, summary, recommendations and limitations.
//!
//! The scale is a sum of indicator points. It is a triage aid, not a probability.
//! The verdict never becomes `malicious_confirmed`: no confirmed source is consulted here.

use katia_core::{Indicator, RiskLevel, Verdict};

use crate::findings::Findings;
use crate::lexicon::Category;
use crate::model::InputKind;

/// Points at which the verdict becomes suspicious.
pub const SUSPICIOUS_POINTS: u32 = 3;

/// Risk level and verdict from the accumulated findings. `analyzed == false` means nothing was checked.
pub fn assess(findings: &Findings, analyzed: bool) -> (RiskLevel, Verdict) {
    if !analyzed {
        return (RiskLevel::Unknown, Verdict::NotAnalyzed);
    }
    let points = findings.total_points();
    let high = findings.has_high();
    let risk = if points >= 10 {
        RiskLevel::Critical
    } else if high || points >= 6 {
        RiskLevel::High
    } else if points >= SUSPICIOUS_POINTS {
        RiskLevel::Medium
    } else {
        RiskLevel::Low
    };
    let verdict = if points >= SUSPICIOUS_POINTS || high {
        Verdict::SuspiciousHeuristic
    } else {
        Verdict::NoKnownDetections
    };
    (risk, verdict)
}

/// Spanish label of a risk level.
pub fn risk_label(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Unknown => "desconocido",
        RiskLevel::Low => "bajo",
        RiskLevel::Medium => "medio",
        RiskLevel::High => "alto",
        RiskLevel::Critical => "crítico",
    }
}

/// Summary sentence shown at the top of the result.
pub fn summary(
    kind: InputKind,
    verdict: Verdict,
    risk: RiskLevel,
    indicators: &[Indicator],
) -> String {
    match verdict {
        Verdict::NotAnalyzed => {
            "No se ha analizado: el contenido no contiene datos que el análisis pueda evaluar."
                .to_string()
        }
        Verdict::SuspiciousHeuristic => format!(
            "Se han detectado {} indicadores heurísticos en {} (riesgo {}). Es un análisis orientativo: no confirma fraude ni garantiza que el contenido sea seguro.",
            indicators.len(),
            kind.label().to_lowercase(),
            risk_label(risk)
        ),
        _ => format!(
            "No se han detectado indicadores heurísticos en {}. Esto no significa que el contenido sea legítimo: las reglas son limitadas y no consultan reputación externa.",
            kind.label().to_lowercase()
        ),
    }
}

/// Facts about the input that drive the recommendations.
pub struct RecommendationContext<'a> {
    pub has_links: bool,
    pub categories: &'a [Category],
    pub has_risky_attachment: bool,
    pub suspicious: bool,
    pub sender_mismatch: bool,
}

/// Recommendations for the user. Always includes the reminder that the analysis is heuristic.
pub fn recommendations(context: &RecommendationContext<'_>) -> Vec<String> {
    let mut out = vec![
        "Este resultado es heurístico y orientativo. No lo uses como prueba de que el mensaje es legítimo ni de que es fraude.".to_string(),
    ];
    if context.has_links {
        out.push("No abras los enlaces del mensaje. Para comprobar un servicio, escribe tú mismo su dirección oficial o usa su aplicación.".to_string());
    }
    if context.categories.contains(&Category::Credentials) {
        out.push(
            "No facilites contraseñas, códigos ni datos bancarios a través de este mensaje."
                .to_string(),
        );
    }
    if context.categories.contains(&Category::Payment) {
        out.push(
            "No hagas pagos, transferencias ni compres tarjetas regalo solicitadas por mensaje."
                .to_string(),
        );
    }
    if context.has_risky_attachment {
        out.push("No abras ningún adjunto. Si ya lo has descargado, no lo ejecutes y consulta con alguien de soporte técnico.".to_string());
    }
    if context.sender_mismatch {
        out.push("Revisa la dirección de respuesta antes de contestar y no sigas instrucciones que cambien el destinatario.".to_string());
    }
    if context.suspicious {
        out.push("Contacta con la entidad o servicio supuestamente remitente por un canal oficial que ya conozcas, no con los datos del mensaje.".to_string());
        out.push("Si ya has facilitado datos o pagado, cambia las contraseñas afectadas, avisa a tu banco y, en España, notifícalo a INCIBE (línea 017).".to_string());
    }
    out.push(
        "Notifica el mensaje a tu proveedor de correo o de SMS como spam o phishing.".to_string(),
    );
    out
}

/// Limitations of this analysis for the given input.
pub fn limitations(kind: InputKind, body_truncated: bool, has_headers: bool) -> Vec<String> {
    let mut out = vec![
        "Análisis local por reglas: no consulta reputación de dominios ni listas externas (ninguna fuente configurada).".to_string(),
        "El léxico cubre español e inglés con listas cortas; otros idiomas no se evalúan.".to_string(),
        "Los adjuntos no se abren ni se ejecutan: solo se calcula su SHA-256 y se revisa su nombre.".to_string(),
        "El HTML se analiza como texto: no se cargan imágenes, scripts ni enlaces.".to_string(),
        "No se comprueban DNS, WHOIS ni si los dominios existen o están activos.".to_string(),
        "Las listas de marcas, acortadores y extensiones de riesgo son limitadas y no exhaustivas; pueden producir falsos positivos.".to_string(),
        "Sin conexión: el análisis no realiza ninguna petición de red.".to_string(),
    ];
    if has_headers {
        out.push("SPF, DKIM y DMARC solo se leen de Authentication-Results o Received-SPF. Si el mensaje no los incluye, el resultado es 'sin información', no 'correcto'.".to_string());
    }
    if body_truncated {
        out.push("El cuerpo supera el límite de análisis de texto; solo se han revisado los primeros caracteres.".to_string());
    }
    match kind {
        InputKind::Url => {
            out.push("Solo se han analizado URLs; no hay texto del mensaje.".to_string())
        }
        InputKind::Headers => out.push(
            "Solo se han analizado cabeceras y asunto; el cuerpo no está incluido.".to_string(),
        ),
        InputKind::Sms => out.push(
            "En SMS no se puede verificar el número remitente ni la red de origen.".to_string(),
        ),
        _ => {}
    }
    out
}
