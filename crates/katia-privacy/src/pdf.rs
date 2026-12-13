//! PDF document properties: the Info dictionary and the XMP stream referenced by the catalog.
//! Read-only (lopdf). Encrypted files are not inspected. Cleaning is not offered for PDF.

use katia_core::result::RiskLevel;
use lopdf::{Dictionary, Document, Object};

use crate::extract::{Extracted, classify_xmp, raw, severity_for_field};
use crate::model::FindingGroup;
use crate::util::decode_pdf_text;
use crate::xml;

/// Standard keys of the Info dictionary (PDF 32000-1, table 317).
const STANDARD_INFO_KEYS: &[&str] = &[
    "Title",
    "Author",
    "Subject",
    "Keywords",
    "Creator",
    "Producer",
    "CreationDate",
    "ModDate",
    "Trapped",
];

/// Upper bound for one decompressed XMP stream.
const MAX_XMP_BYTES: usize = 4 * 1024 * 1024;

pub fn inspect(data: &[u8], out: &mut Extracted) {
    let document = match Document::load_mem(data) {
        Ok(document) => document,
        Err(_) => {
            out.parse_failed = true;
            out.limitations.push("PDF no legible o dañado".to_string());
            return;
        }
    };
    if document.is_encrypted() {
        out.limitations
            .push("PDF cifrado: no se inspecciona su contenido de metadatos".to_string());
        return;
    }

    if let Some(info) = resolve_dict(&document, document.trailer.get(b"Info").ok()) {
        for (key, value) in info.iter() {
            let name = String::from_utf8_lossy(key).into_owned();
            let text = match value {
                Object::String(bytes, _) => decode_pdf_text(bytes),
                Object::Name(bytes) => String::from_utf8_lossy(bytes).into_owned(),
                _ => continue,
            };
            let standard = STANDARD_INFO_KEYS.contains(&name.as_str());
            out.fields.push(raw(
                FindingGroup::Document,
                name.clone(),
                text,
                "PDF Info (diccionario de información)",
                standard,
                severity_for_field(&name),
            ));
        }
    }

    read_catalog_xmp(&document, out);
}

fn resolve_dict<'a>(document: &'a Document, object: Option<&'a Object>) -> Option<&'a Dictionary> {
    let object = object?;
    let (_, resolved) = document.dereference(object).ok()?;
    resolved.as_dict().ok()
}

fn read_catalog_xmp(document: &Document, out: &mut Extracted) {
    let Some(catalog) = resolve_dict(document, document.trailer.get(b"Root").ok()) else {
        return;
    };
    let Ok(metadata_ref) = catalog.get(b"Metadata") else {
        return;
    };
    let Ok((_, metadata)) = document.dereference(metadata_ref) else {
        return;
    };
    let Object::Stream(stream) = metadata else {
        return;
    };
    // Bounded decompression: a hostile stream must not expand without limit.
    let Ok(body) = stream.decompressed_content_with_limit(MAX_XMP_BYTES) else {
        out.limitations
            .push("XMP del catálogo PDF no legible o demasiado grande".to_string());
        return;
    };
    let text = String::from_utf8_lossy(&body).into_owned();
    match xml::leaves(&text) {
        Ok(leaves) => {
            for leaf in leaves {
                let (group, standard) = classify_xmp(&leaf.name);
                let severity: RiskLevel = if group == FindingGroup::Gps {
                    RiskLevel::High
                } else {
                    severity_for_field(&leaf.name)
                };
                out.fields.push(raw(
                    group,
                    leaf.name,
                    leaf.value,
                    "PDF XMP (metadatos del catálogo)",
                    standard,
                    severity,
                ));
            }
        }
        Err(_) => out
            .limitations
            .push("XMP del catálogo PDF no válido".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::xmp_packet;
    use lopdf::Stream;

    /// PDF with an Info dictionary (Author, UTF-16 Title) and an XMP stream in the catalog.
    pub fn sample_pdf() -> Vec<u8> {
        let mut doc = Document::with_version("1.5");
        let mut info = Dictionary::new();
        info.set("Author", Object::string_literal("Ana Lopez"));
        info.set("Producer", Object::string_literal("KATIA Writer"));
        info.set(
            "Title",
            Object::string_literal(vec![0xFE, 0xFF, 0x00, 0x49, 0x00, 0x6E, 0x00, 0x66]),
        );
        let info_id = doc.add_object(info);
        doc.trailer.set("Info", info_id);

        let metadata_id = doc.add_object(Stream::new(Dictionary::new(), xmp_packet().into_bytes()));
        let mut catalog = Dictionary::new();
        catalog.set("Type", Object::Name(b"Catalog".to_vec()));
        catalog.set("Metadata", metadata_id);
        let catalog_id = doc.add_object(catalog);
        doc.trailer.set("Root", catalog_id);

        let mut buffer = Vec::new();
        let saved = doc.save_to(&mut buffer);
        assert!(saved.is_ok());
        buffer
    }

    #[test]
    fn reads_info_dictionary_and_catalog_xmp() {
        let mut out = Extracted::default();
        inspect(&sample_pdf(), &mut out);
        assert!(out.limitations.is_empty(), "{:?}", out.limitations);
        let author = out
            .fields
            .iter()
            .find(|f| f.field == "Author")
            .expect("Author");
        assert_eq!(author.value, "Ana Lopez");
        assert!(author.standard);
        assert_eq!(author.severity, RiskLevel::Medium);
        let title = out
            .fields
            .iter()
            .find(|f| f.field == "Title")
            .expect("Title");
        assert_eq!(title.value, "Inf");
        assert!(
            out.fields
                .iter()
                .any(|f| f.field == "xmp:CreatorTool" && f.value == "Camera 9")
        );
        assert!(
            out.fields
                .iter()
                .any(|f| f.group == FindingGroup::Gps && f.field == "exif:GPSLatitude")
        );
        assert!(out.removals.is_empty());
    }

    #[test]
    fn garbage_is_reported_as_unparsed() {
        let mut out = Extracted::default();
        inspect(b"%PDF-1.4 truncado", &mut out);
        assert!(out.parse_failed);
    }
}
