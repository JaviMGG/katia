//! PNG: chunk layout, text and eXIf extraction, and cleaning by chunk removal.
//!
//! Removed: `tEXt`, `zTXt`, `iTXt` (all text, including XMP packets) and `eXIf`, plus any bytes
//! after `IEND`. Critical and other ancillary chunks are copied byte for byte with their CRCs.

use std::io::Read;

use flate2::read::ZlibDecoder;
use katia_core::result::RiskLevel;

use crate::exif;
use crate::extract::{Extracted, raw, severity_for_field};
use crate::jpeg::read_xmp;
use crate::model::{FindingGroup, RemovalItem};
use crate::util::crc32;

const SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
/// Upper bound for one decompressed text chunk.
const MAX_TEXT_BYTES: u64 = 4 * 1024 * 1024;
/// Keywords defined by the PNG specification for tEXt, zTXt and iTXt.
const STANDARD_KEYWORDS: &[&str] = &[
    "Title",
    "Author",
    "Description",
    "Copyright",
    "Creation Time",
    "Software",
    "Disclaimer",
    "Warning",
    "Source",
    "Comment",
];
const XMP_KEYWORD: &str = "XML:com.adobe.xmp";

/// One chunk. `start..end` covers length, type, data and CRC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    pub kind: [u8; 4],
    pub start: usize,
    pub end: usize,
    pub data_start: usize,
    pub data_end: usize,
    pub crc_ok: bool,
}

/// Chunk structure of a PNG file as far as it could be walked.
#[derive(Debug, Default)]
pub struct Layout {
    pub chunks: Vec<Chunk>,
    pub iend_end: Option<usize>,
    pub warnings: Vec<String>,
}

pub fn layout(data: &[u8]) -> Layout {
    let mut out = Layout::default();
    if data.len() < 8 || data[..8] != SIGNATURE {
        out.warnings.push("firma PNG ausente".to_string());
        return out;
    }
    let len = data.len();
    let mut pos = 8usize;
    while pos < len {
        if pos + 8 > len {
            out.warnings.push("chunk PNG truncado".to_string());
            return out;
        }
        let length = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        let Ok(length) = usize::try_from(length) else {
            out.warnings
                .push("longitud de chunk PNG no válida".to_string());
            return out;
        };
        let kind = [data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]];
        let data_start = pos + 8;
        let Some(data_end) = data_start.checked_add(length) else {
            out.warnings
                .push("longitud de chunk PNG no válida".to_string());
            return out;
        };
        if data_end + 4 > len {
            out.warnings.push("chunk PNG truncado".to_string());
            return out;
        }
        let stored = u32::from_be_bytes([
            data[data_end],
            data[data_end + 1],
            data[data_end + 2],
            data[data_end + 3],
        ]);
        let crc_ok = crc32(&data[pos + 4..data_end]) == stored;
        let end = data_end + 4;
        out.chunks.push(Chunk {
            kind,
            start: pos,
            end,
            data_start,
            data_end,
            crc_ok,
        });
        pos = end;
        if &kind == b"IEND" {
            out.iend_end = Some(end);
            return out;
        }
    }
    out.warnings
        .push("PNG sin chunk IEND: estructura incompleta".to_string());
    out
}

fn removal_kind(kind: &[u8; 4]) -> Option<(&'static str, &'static str)> {
    match kind {
        b"tEXt" | b"zTXt" | b"iTXt" => Some(("png_text", "Texto (tEXt/zTXt/iTXt)")),
        b"eXIf" => Some(("png_exif", "EXIF (eXIf)")),
        _ => None,
    }
}

fn inflate(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    ZlibDecoder::new(data)
        .take(MAX_TEXT_BYTES + 1)
        .read_to_end(&mut out)
        .ok()?;
    if u64::try_from(out.len()).unwrap_or(u64::MAX) > MAX_TEXT_BYTES {
        return None;
    }
    Some(out)
}

/// Splits `keyword\0rest` and returns the keyword and the remaining bytes.
fn split_keyword(data: &[u8]) -> Option<(String, &[u8])> {
    let nul = data.iter().position(|&b| b == 0)?;
    let keyword: String = data[..nul].iter().map(|&b| char::from(b)).collect();
    Some((keyword, &data[nul + 1..]))
}

/// Decodes the text of one text chunk. Returns `(keyword, text_bytes, is_utf8)`.
fn text_of(kind: &[u8; 4], data: &[u8]) -> Option<(String, Vec<u8>, bool)> {
    match kind {
        b"tEXt" => {
            let (keyword, text) = split_keyword(data)?;
            Some((keyword, text.to_vec(), false))
        }
        b"zTXt" => {
            let (keyword, rest) = split_keyword(data)?;
            let (&method, compressed) = rest.split_first()?;
            if method != 0 {
                return None;
            }
            Some((keyword, inflate(compressed)?, false))
        }
        b"iTXt" => {
            let (keyword, rest) = split_keyword(data)?;
            let (&compression_flag, rest) = rest.split_first()?;
            let (&_method, rest) = rest.split_first()?;
            // language tag and translated keyword, each NUL terminated
            let (_, rest) = split_keyword(rest)?;
            let (_, text) = split_keyword(rest)?;
            let bytes = if compression_flag == 1 {
                inflate(text)?
            } else {
                text.to_vec()
            };
            Some((keyword, bytes, true))
        }
        _ => None,
    }
}

pub fn inspect(data: &[u8], out: &mut Extracted) {
    let layout = layout(data);
    for warning in &layout.warnings {
        out.limitations.push(warning.clone());
    }
    if layout.iend_end.is_none() {
        out.parse_failed = layout.chunks.is_empty();
        out.clean_block = Some("el PNG no tiene IEND; no se puede limpiar sin riesgo".to_string());
    }
    for (index, chunk) in layout.chunks.iter().enumerate() {
        let number = index + 1;
        let kind_text = String::from_utf8_lossy(&chunk.kind).into_owned();
        if !chunk.crc_ok {
            out.limitations
                .push(format!("CRC no válido en el chunk PNG #{number}"));
        }
        if let Some((kind, label)) = removal_kind(&chunk.kind) {
            out.removals.push(RemovalItem {
                kind: kind.to_string(),
                label: label.to_string(),
                location: format!("chunk #{number} ({kind_text})"),
                bytes: (chunk.end - chunk.start) as u64,
            });
        }
        let body = &data[chunk.data_start..chunk.data_end];
        match &chunk.kind {
            b"tEXt" | b"zTXt" | b"iTXt" => read_text_chunk(chunk, body, number, &kind_text, out),
            b"eXIf" => {
                let block = body.strip_prefix(b"Exif\0\0").unwrap_or(body);
                match exif::parse_tiff_block(block.to_vec()) {
                    Some(parsed) => {
                        exif::collect(&parsed, &format!("PNG eXIf (chunk #{number})"), out)
                    }
                    None => out
                        .limitations
                        .push(format!("eXIf no legible en el chunk PNG #{number}")),
                }
            }
            _ => {}
        }
    }
    if let Some(iend_end) = layout.iend_end
        && iend_end < data.len()
    {
        let bytes = (data.len() - iend_end) as u64;
        out.fields.push(raw(
            FindingGroup::Document,
            "Datos tras IEND",
            format!("{bytes} bytes"),
            "PNG después de IEND",
            false,
            RiskLevel::Low,
        ));
        out.removals.push(RemovalItem {
            kind: "png_trailing_data".to_string(),
            label: "Datos tras IEND".to_string(),
            location: "después del chunk IEND".to_string(),
            bytes,
        });
    }
}

fn read_text_chunk(
    chunk: &Chunk,
    body: &[u8],
    number: usize,
    kind_text: &str,
    out: &mut Extracted,
) {
    let Some((keyword, text, utf8)) = text_of(&chunk.kind, body) else {
        out.limitations.push(format!(
            "texto PNG no legible en el chunk #{number} ({kind_text})"
        ));
        return;
    };
    if keyword == XMP_KEYWORD {
        read_xmp(&text, number, out);
        return;
    }
    let value = if utf8 {
        String::from_utf8_lossy(&text).into_owned()
    } else {
        text.iter().map(|&b| char::from(b)).collect()
    };
    let standard = STANDARD_KEYWORDS.contains(&keyword.as_str());
    out.fields.push(raw(
        FindingGroup::TextChunk,
        keyword.clone(),
        value,
        format!("PNG {kind_text} (chunk #{number})"),
        standard,
        severity_for_field(&keyword),
    ));
}

/// Produces a clean PNG: all chunks except text and eXIf, copied verbatim, and nothing after IEND.
pub fn clean(data: &[u8]) -> Result<(Vec<u8>, Vec<RemovalItem>), String> {
    let layout = layout(data);
    let iend_end = layout
        .iend_end
        .ok_or_else(|| "el PNG no tiene chunk IEND".to_string())?;
    let mut out = SIGNATURE.to_vec();
    let mut removals = Vec::new();
    for (index, chunk) in layout.chunks.iter().enumerate() {
        if let Some((kind, label)) = removal_kind(&chunk.kind) {
            removals.push(RemovalItem {
                kind: kind.to_string(),
                label: label.to_string(),
                location: format!(
                    "chunk #{} ({})",
                    index + 1,
                    String::from_utf8_lossy(&chunk.kind)
                ),
                bytes: (chunk.end - chunk.start) as u64,
            });
            continue;
        }
        out.extend_from_slice(&data[chunk.start..chunk.end]);
    }
    if iend_end < data.len() {
        removals.push(RemovalItem {
            kind: "png_trailing_data".to_string(),
            label: "Datos tras IEND".to_string(),
            location: "después del chunk IEND".to_string(),
            bytes: (data.len() - iend_end) as u64,
        });
    }
    Ok((out, removals))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{png_chunk, sample_png};
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;

    #[test]
    fn extracts_text_chunks_and_exif() {
        let png = sample_png();
        let mut out = Extracted::default();
        inspect(&png, &mut out);
        let author = out
            .fields
            .iter()
            .find(|f| f.field == "Author")
            .expect("tEXt Author");
        assert_eq!(author.value, "Juan Perez");
        assert!(author.standard);
        let software = out
            .fields
            .iter()
            .find(|f| f.field == "Software")
            .expect("zTXt Software");
        assert_eq!(software.value, "KATIA Camera 3.1");
        assert!(
            out.fields
                .iter()
                .any(|f| f.field == "dc:creator" && f.value == "Ana Lopez")
        );
        assert!(
            out.fields
                .iter()
                .any(|f| f.field == "Make" && f.value.contains("ACME"))
        );
        assert!(out.removals.iter().any(|r| r.kind == "png_exif"));
        assert_eq!(
            out.removals.iter().filter(|r| r.kind == "png_text").count(),
            3
        );
        assert!(out.limitations.iter().all(|l| !l.contains("CRC")));
    }

    #[test]
    fn clean_keeps_image_chunks_and_drops_text() {
        let png = sample_png();
        let (clean, removals) = clean(&png).expect("cleanable");
        assert_eq!(removals.len(), 4);
        let remaining = layout(&clean);
        assert!(remaining.warnings.is_empty());
        let kinds: Vec<&[u8]> = remaining.chunks.iter().map(|c| c.kind.as_slice()).collect();
        assert_eq!(
            kinds,
            vec![b"IHDR".as_slice(), b"IDAT".as_slice(), b"IEND".as_slice()]
        );
        assert!(remaining.chunks.iter().all(|c| c.crc_ok));
        assert_eq!(
            clean.len() + removals.iter().map(|r| r.bytes as usize).sum::<usize>(),
            png.len()
        );
    }

    #[test]
    fn invalid_crc_is_reported() {
        let mut png = sample_png();
        let last = png.len() - 1;
        png[last] ^= 0xFF; // corrupt the CRC of the final IEND chunk
        let mut out = Extracted::default();
        inspect(&png, &mut out);
        assert!(out.limitations.iter().any(|l| l.contains("CRC")));
    }

    #[test]
    fn inflate_rejects_bad_zlib() {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        assert!(encoder.write_all(b"hola").is_ok());
        let compressed = encoder.finish().unwrap_or_default();
        assert_eq!(inflate(&compressed).as_deref(), Some(b"hola".as_slice()));
        assert!(inflate(b"no es zlib").is_none());
        assert_eq!(png_chunk(b"IEND", &[]).len(), 12);
    }
}
