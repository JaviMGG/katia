//! Local QR reading. The image is decoded in memory; nothing is opened, fetched or executed.
//! Decoded URLs are analyzed as text. Their preview is shown to the user, who decides whether to visit them.

use std::io::Cursor;

use katia_core::{AnalysisResult, KatiaError, KatiaResult, RiskLevel, Verdict};
use serde::{Deserialize, Serialize};

use crate::analysis::{AnalyzeOptions, LinkAnalysis, analyze_url};
use crate::checks;
use crate::normalize::has_explicit_scheme;

/// Largest accepted image side, in pixels. Protects memory during decoding.
pub const MAX_IMAGE_SIDE: u32 = 8000;
/// Upper bound for decoder allocations.
pub const MAX_DECODE_ALLOC: u64 = 256 * 1024 * 1024;

/// One payload found in the image.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QrPayloadAnalysis {
    pub index: usize,
    /// Decoded text exactly as read. Shown as text; never opened.
    pub text: String,
    pub is_url: bool,
    pub analysis: Option<LinkAnalysis>,
}

/// Decodes every QR code in an image. Returns the distinct payloads in detection order.
pub fn decode_payloads(bytes: &[u8]) -> KatiaResult<Vec<String>> {
    let mut reader = image::ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|_| KatiaError::InvalidInput("el archivo no es una imagen compatible".into()))?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_SIDE);
    limits.max_image_height = Some(MAX_IMAGE_SIDE);
    limits.max_alloc = Some(MAX_DECODE_ALLOC);
    reader.limits(limits);
    let decoded = reader
        .decode()
        .map_err(|_| KatiaError::InvalidInput("no se pudo decodificar la imagen".into()))?;

    let gray = decoded.to_luma8();
    let (width, height) = gray.dimensions();
    let mut prepared =
        rqrr::PreparedImage::prepare_from_greyscale(width as usize, height as usize, |x, y| {
            gray.get_pixel(x as u32, y as u32)[0]
        });
    let mut payloads: Vec<String> = Vec::new();
    for grid in prepared.detect_grids() {
        if let Ok((_, text)) = grid.decode()
            && !payloads.contains(&text)
        {
            payloads.push(text);
        }
    }
    Ok(payloads)
}

/// Whether a QR payload is a link that KATIA should analyze as a URL.
pub fn payload_is_url(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.to_ascii_lowercase().starts_with("www.") {
        return true;
    }
    has_explicit_scheme(trimmed)
        && !trimmed.to_ascii_lowercase().starts_with("mailto:")
        && !trimmed.to_ascii_lowercase().starts_with("tel:")
        && !trimmed.to_ascii_lowercase().starts_with("sms:")
}

/// Aggregated QR result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QrAnalysis {
    pub result: AnalysisResult,
    pub payloads: Vec<QrPayloadAnalysis>,
}

/// Reads and analyzes the QR codes of an image. Remote probing is disabled for QR payloads:
/// the preview must not contact the destination.
pub async fn analyze_qr(
    bytes: &[u8],
    file_name: &str,
    options: &AnalyzeOptions<'_>,
) -> KatiaResult<QrAnalysis> {
    let texts = decode_payloads(bytes)?;
    let qr_options = AnalyzeOptions {
        probe_redirects: false,
        ..*options
    };

    let mut payloads = Vec::with_capacity(texts.len());
    for (index, text) in texts.into_iter().enumerate() {
        let is_url = payload_is_url(&text);
        let analysis = if is_url {
            analyze_url(&text, &qr_options).await.ok()
        } else {
            None
        };
        payloads.push(QrPayloadAnalysis {
            index: index + 1,
            text,
            is_url,
            analysis,
        });
    }

    let mut result = AnalysisResult::new("link_qr_read", "");
    result.evidence = vec![katia_core::Evidence {
        label: "Archivo".into(),
        value: file_name.to_string(),
        source: "local:qr".into(),
    }];
    for payload in &payloads {
        result.evidence.push(katia_core::Evidence {
            label: format!("QR {} (texto)", payload.index),
            value: payload.text.clone(),
            source: "local:qr".into(),
        });
    }
    let url_count = payloads.iter().filter(|p| p.analysis.is_some()).count();
    if payloads.is_empty() {
        result.summary = "No se ha encontrado ningún código QR legible en la imagen. Esto no descarta que exista uno con otro formato o resolución.".into();
        result.verdict = Verdict::Unknown;
        result.risk = RiskLevel::Unknown;
    } else {
        result.summary = format!(
            "Se han leído {} código(s) QR; {} contiene(n) una URL. Ninguna URL se ha abierto.",
            payloads.len(),
            url_count
        );
        for payload in &payloads {
            if let Some(analysis) = &payload.analysis {
                result
                    .indicators
                    .extend(analysis.result.indicators.iter().cloned());
            }
        }
        result.verdict = aggregate_verdict(
            payloads
                .iter()
                .filter_map(|p| p.analysis.as_ref().map(|a| a.result.verdict)),
        );
        result.risk = payloads
            .iter()
            .filter_map(|p| p.analysis.as_ref().map(|a| a.result.risk))
            .max_by_key(|level| checks::risk_rank(*level))
            .unwrap_or(RiskLevel::Unknown);
        if url_count == 0 {
            result.verdict = Verdict::NotAnalyzed;
        }
    }
    result.limitations = vec![
        "El código se lee en memoria; no se abre ni se descarga ningún enlace.".into(),
        "La decodificación cubre QR estándar. Códigos dañados o muy pequeños pueden no leerse."
            .into(),
    ];
    result.recommendations = vec![
        "Antes de visitar una URL de un QR, revisa el dominio mostrado y confirma que es el oficial.".into(),
    ];
    Ok(QrAnalysis { result, payloads })
}

/// Worst verdict first: confirmed malicious, heuristic, unknown, not analyzed, no detections.
fn aggregate_verdict(verdicts: impl Iterator<Item = Verdict>) -> Verdict {
    fn rank(v: Verdict) -> u8 {
        match v {
            Verdict::MaliciousConfirmed => 5,
            Verdict::SuspiciousHeuristic => 4,
            Verdict::Unknown => 3,
            Verdict::NotAnalyzed => 2,
            Verdict::NoKnownDetections => 1,
        }
    }
    verdicts
        .max_by_key(|v| rank(*v))
        .unwrap_or(Verdict::NotAnalyzed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Renders a QR code for `data` as a PNG byte buffer, generated at test time.
    fn qr_png(data: &str) -> Vec<u8> {
        let code = qrcode::QrCode::new(data.as_bytes()).expect("encodes");
        let modules = code.width();
        let colors = code.to_colors();
        let scale = 6usize;
        let quiet = 4usize;
        let side = (modules + quiet * 2) * scale;
        let mut img = image::GrayImage::from_pixel(side as u32, side as u32, image::Luma([255u8]));
        for y in 0..modules {
            for x in 0..modules {
                if colors[y * modules + x] == qrcode::Color::Dark {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            let px = ((x + quiet) * scale + dx) as u32;
                            let py = ((y + quiet) * scale + dy) as u32;
                            img.put_pixel(px, py, image::Luma([0u8]));
                        }
                    }
                }
            }
        }
        let mut out = Vec::new();
        img.write_to(&mut Cursor::new(&mut out), image::ImageFormat::Png)
            .expect("png encodes");
        out
    }

    #[test]
    fn decodes_a_generated_qr_code() {
        let payloads =
            decode_payloads(&qr_png("https://example.com/menu?table=4")).expect("decodes");
        assert_eq!(
            payloads,
            vec!["https://example.com/menu?table=4".to_string()]
        );
    }

    #[test]
    fn blank_image_has_no_payloads() {
        let mut out = Vec::new();
        image::GrayImage::from_pixel(64, 64, image::Luma([255u8]))
            .write_to(&mut Cursor::new(&mut out), image::ImageFormat::Png)
            .expect("png encodes");
        assert!(decode_payloads(&out).expect("decodes").is_empty());
    }

    #[test]
    fn non_image_bytes_are_rejected() {
        assert!(matches!(
            decode_payloads(b"this is not an image at all"),
            Err(KatiaError::InvalidInput(_))
        ));
    }

    #[test]
    fn payload_classification() {
        assert!(payload_is_url("https://example.com"));
        assert!(payload_is_url("www.example.com"));
        assert!(payload_is_url("javascript:alert(1)"));
        assert!(!payload_is_url("mailto:someone@example.com"));
        assert!(!payload_is_url("WIFI:S:home;T:WPA;P:secret;;"));
    }

    #[tokio::test]
    async fn qr_with_url_is_analyzed_but_not_opened() {
        let options = AnalyzeOptions {
            probe_redirects: true,
            offline: false,
            sources: &[],
            external_confirmed: false,
        };
        let qr = analyze_qr(&qr_png("http://0x7f000001/login"), "menu.png", &options)
            .await
            .expect("analyzes");
        assert_eq!(qr.payloads.len(), 1);
        assert!(qr.payloads[0].is_url);
        assert_eq!(qr.result.verdict, Verdict::SuspiciousHeuristic);
        let analysis = qr.payloads[0].analysis.as_ref().expect("url analysis");
        assert!(
            analysis.redirect.is_none(),
            "QR payloads never contact the destination"
        );
    }
}
