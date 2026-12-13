//! EML adapter over `mail-parser`. Reads addresses, decoded bodies and attachment metadata.
//! Attachments are hashed and described; they are never opened, decoded to disk or executed.

use mail_parser::MessageParser;
use sha2::{Digest, Sha256};

use crate::model::AttachmentInfo;

/// Lowercase hexadecimal SHA-256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Message fields needed by the analysis, already decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMessage {
    pub from_name: Option<String>,
    pub from_address: Option<String>,
    pub reply_to: Option<String>,
    pub subject: Option<String>,
    pub text_body: String,
    pub html_body: Option<String>,
    pub attachments: Vec<AttachmentInfo>,
}

/// Parses an RFC 5322 message. `None` when the bytes cannot be read as a message.
pub fn parse(raw: &[u8]) -> Option<ParsedMessage> {
    let message = MessageParser::default().parse(raw)?;
    let from = message.from().and_then(|list| list.first());
    let from_name = from.as_ref().and_then(|m| m.name()).map(str::to_string);
    let from_address = from.as_ref().and_then(|m| m.address()).map(str::to_string);
    let reply_to = message
        .reply_to()
        .and_then(|list| list.first())
        .and_then(|m| m.address())
        .map(str::to_string);
    let subject = message.subject().map(str::to_string);
    let text_body = message
        .text_bodies()
        .map(|body| body.into_owned())
        .collect::<Vec<_>>()
        .join("\n");
    let html_parts: Vec<String> = message
        .html_bodies()
        .map(|body| body.into_owned())
        .collect();
    let html_body = (!html_parts.is_empty()).then(|| html_parts.join("\n"));

    let attachments = message
        .attachments()
        .map(|part| {
            let decoded = part.decoded();
            let bytes: &[u8] = &decoded;
            let content_type = part.content_type().map(|ct| match ct.subtype() {
                Some(sub) => format!("{}/{}", ct.ctype(), sub),
                None => ct.ctype().to_string(),
            });
            AttachmentInfo {
                name: part
                    .attachment_name()
                    .map(str::to_string)
                    .unwrap_or_else(|| "(sin nombre)".to_string()),
                content_type,
                size_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                sha256: sha256_hex(bytes),
            }
        })
        .collect();

    Some(ParsedMessage {
        from_name,
        from_address,
        reply_to,
        subject,
        text_body,
        html_body,
        attachments,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_headers_body_and_hashes_attachment() {
        let raw = concat!(
            "From: \"Soporte BBVA\" <aviso@evil-mail.xyz>\r\n",
            "Reply-To: otro@ejemplo.net\r\n",
            "Subject: Urgente: verifica tu cuenta\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=\"b1\"\r\n",
            "\r\n",
            "--b1\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n",
            "\r\n",
            "Introduce tu contraseña hoy.\r\n",
            "--b1\r\n",
            "Content-Type: application/octet-stream\r\n",
            "Content-Disposition: attachment; filename=\"factura.pdf.exe\"\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "TVqQAAMAAAAEAAAA\r\n",
            "--b1--\r\n",
        );
        let parsed = parse(raw.as_bytes()).expect("message");
        assert_eq!(parsed.from_name.as_deref(), Some("Soporte BBVA"));
        assert_eq!(parsed.from_address.as_deref(), Some("aviso@evil-mail.xyz"));
        assert_eq!(parsed.reply_to.as_deref(), Some("otro@ejemplo.net"));
        assert!(parsed.text_body.contains("contraseña"));
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(parsed.attachments[0].name, "factura.pdf.exe");
        assert_eq!(parsed.attachments[0].sha256.len(), 64);
    }

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
