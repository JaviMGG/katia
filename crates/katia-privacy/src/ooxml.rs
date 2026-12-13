//! OOXML (docx, xlsx, pptx) document properties from `docProps/core.xml` and `docProps/app.xml`.
//! Read-only. Cleaning is not offered for OOXML.
//!
//! Limits (zip bombs and hostile archives): at most `MAX_ENTRIES` central-directory entries and
//! `MAX_PART_BYTES` decompressed bytes per part. `docProps/custom.xml` is not read.

use std::io::{Cursor, Read};

use zip::ZipArchive;

use crate::extract::{Extracted, raw, severity_for_field};
use crate::model::FindingGroup;
use crate::xml;

pub const MAX_ENTRIES: usize = 2_000;
pub const MAX_PART_BYTES: u64 = 4 * 1024 * 1024;

const PARTS: &[(&str, &str)] = &[
    ("docProps/core.xml", "Propiedades principales (core.xml)"),
    ("docProps/app.xml", "Propiedades de aplicación (app.xml)"),
];

pub fn inspect(data: &[u8], out: &mut Extracted) {
    let mut archive = match ZipArchive::new(Cursor::new(data)) {
        Ok(archive) => archive,
        Err(_) => {
            out.parse_failed = true;
            out.limitations.push("paquete OOXML no legible".to_string());
            return;
        }
    };
    if archive.len() > MAX_ENTRIES {
        out.parse_failed = true;
        out.limitations.push(format!(
            "paquete OOXML con más de {MAX_ENTRIES} entradas: no se analiza"
        ));
        return;
    }

    for (part, description) in PARTS {
        match read_part(&mut archive, part) {
            Ok(None) => {}
            Ok(Some(text)) => match xml::leaves(&text) {
                Ok(leaves) => {
                    for leaf in leaves {
                        let standard = true;
                        out.fields.push(raw(
                            FindingGroup::Document,
                            leaf.name.clone(),
                            leaf.value,
                            format!("OOXML {part} ({description})"),
                            standard,
                            severity_for_field(&leaf.name),
                        ));
                    }
                }
                Err(_) => out.limitations.push(format!("XML no válido en {part}")),
            },
            Err(message) => out.limitations.push(message),
        }
    }
}

/// Reads one part within the size limit. `Ok(None)` when the part does not exist.
fn read_part(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    name: &str,
) -> Result<Option<String>, String> {
    let file = match archive.by_name(name) {
        Ok(file) => file,
        Err(zip::result::ZipError::FileNotFound) => return Ok(None),
        Err(_) => return Err(format!("entrada {name} no legible")),
    };
    if file.size() > MAX_PART_BYTES {
        return Err(format!("{name} supera el límite de tamaño y no se analiza"));
    }
    let mut buffer = Vec::new();
    file.take(MAX_PART_BYTES + 1)
        .read_to_end(&mut buffer)
        .map_err(|_| format!("{name} no legible"))?;
    if u64::try_from(buffer.len()).unwrap_or(u64::MAX) > MAX_PART_BYTES {
        return Err(format!("{name} supera el límite de tamaño y no se analiza"));
    }
    Ok(Some(String::from_utf8_lossy(&buffer).into_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::sample_ooxml;

    #[test]
    fn reads_core_and_app_properties() {
        let mut out = Extracted::default();
        inspect(&sample_ooxml(), &mut out);
        assert!(
            out.fields
                .iter()
                .any(|f| f.field == "dc:creator" && f.value == "Ana Lopez")
        );
        assert!(out.fields.iter().any(|f| f.field == "cp:lastModifiedBy"));
        assert!(
            out.fields
                .iter()
                .any(|f| f.field == "Company" && f.value == "ACME Corp")
        );
        assert!(out.limitations.is_empty(), "{:?}", out.limitations);
    }

    #[test]
    fn rejects_non_zip_input() {
        let mut out = Extracted::default();
        inspect(b"no es un zip", &mut out);
        assert!(out.parse_failed);
    }
}
