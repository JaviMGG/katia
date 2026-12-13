//! JPEG: segment layout, metadata extraction and cleaning without re-encoding.
//!
//! Removed: APP1 with an EXIF or XMP header (including extended XMP), APP13 (Photoshop/IPTC),
//! COM comments, and bytes after EOI. Everything else is copied byte for byte, including the
//! entropy-coded image data. Unknown APP1 segments are kept and reported as a limitation.

use katia_core::result::RiskLevel;

use crate::exif;
use crate::extract::{Extracted, classify_xmp, raw, severity_for_field};
use crate::model::{FindingGroup, RemovalItem};
use crate::xml;

const EXIF_HEADER: &[u8] = b"Exif\0\0";
const XMP_HEADER: &[u8] = b"http://ns.adobe.com/xap/1.0/\0";
const XMP_EXT_HEADER: &[u8] = b"http://ns.adobe.com/xmp/extension/\0";
const PHOTOSHOP_HEADER: &[u8] = b"Photoshop 3.0\0";

/// One marker segment. `start..end` covers the marker bytes, the length field and the payload
/// (for SOS, also the entropy-coded data that follows it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub marker: u8,
    pub start: usize,
    pub end: usize,
    pub payload_start: usize,
    pub payload_end: usize,
}

/// Structure of a JPEG file as far as it could be walked.
#[derive(Debug, Default)]
pub struct Layout {
    pub segments: Vec<Segment>,
    /// Offset just after the EOI marker, when found.
    pub eoi_end: Option<usize>,
    pub warnings: Vec<String>,
}

/// Walks the marker structure from SOI to EOI.
pub fn layout(data: &[u8]) -> Layout {
    let mut out = Layout::default();
    if data.len() < 4 || data[0] != 0xFF || data[1] != 0xD8 {
        out.warnings.push("cabecera JPEG (SOI) ausente".to_string());
        return out;
    }
    let len = data.len();
    let mut pos = 2usize;
    while pos < len {
        if data[pos] != 0xFF {
            out.warnings
                .push("marcador JPEG esperado no encontrado".to_string());
            return out;
        }
        // Fill bytes: any number of 0xFF may precede a marker.
        let mut p = pos;
        while p + 1 < len && data[p + 1] == 0xFF {
            p += 1;
        }
        if p + 1 >= len {
            break;
        }
        let marker = data[p + 1];
        if marker == 0x00 {
            out.warnings
                .push("secuencia de marcador JPEG no válida".to_string());
            return out;
        }
        if marker == 0xD9 {
            out.eoi_end = Some(p + 2);
            return out;
        }
        if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            out.segments.push(Segment {
                marker,
                start: pos,
                end: p + 2,
                payload_start: p + 2,
                payload_end: p + 2,
            });
            pos = p + 2;
            continue;
        }
        if p + 4 > len {
            out.warnings.push("segmento JPEG truncado".to_string());
            return out;
        }
        let seg_len = usize::from(u16::from_be_bytes([data[p + 2], data[p + 3]]));
        if seg_len < 2 || p + 2 + seg_len > len {
            out.warnings
                .push("longitud de segmento JPEG no válida".to_string());
            return out;
        }
        let header_end = p + 2 + seg_len;
        let mut end = header_end;
        if marker == 0xDA {
            // Entropy-coded data runs until a marker other than RSTn or stuffed 0xFF00.
            let mut q = header_end;
            while q + 1 < len {
                let next = data[q + 1];
                let is_marker = data[q] == 0xFF
                    && next != 0x00
                    && next != 0xFF
                    && !(0xD0..=0xD7).contains(&next);
                if is_marker {
                    break;
                }
                q += 1;
            }
            end = q.min(len);
        }
        out.segments.push(Segment {
            marker,
            start: pos,
            end,
            payload_start: p + 4,
            payload_end: header_end,
        });
        pos = end;
    }
    out.warnings
        .push("JPEG sin marcador EOI: estructura incompleta".to_string());
    out
}

/// Kind and label of a segment that a clean copy removes, or `None` when it is kept.
fn removal_kind(marker: u8, payload: &[u8]) -> Option<(&'static str, &'static str)> {
    match marker {
        0xE1 if payload.starts_with(EXIF_HEADER) => Some(("jpeg_app1_exif", "APP1 (EXIF)")),
        0xE1 if payload.starts_with(XMP_HEADER) || payload.starts_with(XMP_EXT_HEADER) => {
            Some(("jpeg_app1_xmp", "APP1 (XMP)"))
        }
        0xED => Some(("jpeg_app13", "APP13 (Photoshop/IPTC)")),
        0xFE => Some(("jpeg_comment", "COM (comentario)")),
        _ => None,
    }
}

fn trailing_removal(data_len: usize, eoi_end: usize) -> Option<RemovalItem> {
    (data_len > eoi_end).then(|| RemovalItem {
        kind: "jpeg_trailing_data".to_string(),
        label: "Datos tras EOI".to_string(),
        location: "después del marcador EOI".to_string(),
        bytes: (data_len - eoi_end) as u64,
    })
}

/// Extracts metadata and the removal plan from a JPEG.
pub fn inspect(data: &[u8], out: &mut Extracted) {
    let layout = layout(data);
    for warning in &layout.warnings {
        out.limitations.push(warning.clone());
    }
    match layout.eoi_end {
        None => {
            out.parse_failed = true;
            out.clean_block =
                Some("el JPEG no tiene marcador EOI; no se puede limpiar sin riesgo".to_string());
        }
        Some(eoi_end) => {
            if let Some(item) = trailing_removal(data.len(), eoi_end) {
                out.fields.push(raw(
                    FindingGroup::Document,
                    "Datos tras EOI",
                    format!("{} bytes", item.bytes),
                    "JPEG después de EOI",
                    false,
                    RiskLevel::Low,
                ));
                out.removals.push(item);
            }
        }
    }

    for (index, segment) in layout.segments.iter().enumerate() {
        let number = index + 1;
        let payload = &data[segment.payload_start..segment.payload_end];
        let removal = removal_kind(segment.marker, payload);
        if let Some((kind, label)) = removal {
            out.removals.push(RemovalItem {
                kind: kind.to_string(),
                label: label.to_string(),
                location: format!("segmento #{number} (desplazamiento {})", segment.start),
                bytes: (segment.end - segment.start) as u64,
            });
        }
        match segment.marker {
            0xE1 => read_app1(payload, number, out),
            0xED => read_app13(payload, number, out),
            0xFE => {
                let text = String::from_utf8_lossy(payload)
                    .trim_end_matches('\0')
                    .to_string();
                out.fields.push(raw(
                    FindingGroup::Comment,
                    "COM",
                    text,
                    format!("JPEG COM (segmento #{number})"),
                    true,
                    RiskLevel::Low,
                ));
            }
            _ => {}
        }
    }
}

fn read_app1(payload: &[u8], number: usize, out: &mut Extracted) {
    if let Some(block) = payload.strip_prefix(EXIF_HEADER) {
        match exif::parse_tiff_block(block.to_vec()) {
            Some(parsed) => exif::collect(
                &parsed,
                &format!("JPEG APP1 EXIF (segmento #{number})"),
                out,
            ),
            None => out
                .limitations
                .push(format!("EXIF no legible en el segmento #{number}")),
        }
    } else if let Some(body) = payload.strip_prefix(XMP_HEADER) {
        read_xmp(body, number, out);
    } else if payload.starts_with(XMP_EXT_HEADER) {
        out.limitations.push(format!(
            "XMP extendido en el segmento #{number}: no se analiza su contenido, pero se elimina en la copia"
        ));
    } else {
        out.limitations.push(format!(
            "segmento APP1 desconocido #{number}: conservado en la copia y no analizado"
        ));
    }
}

/// Reads an XMP packet. Shared with PNG (iTXt `XML:com.adobe.xmp`) and PDF catalogs.
pub fn read_xmp(body: &[u8], number: usize, out: &mut Extracted) {
    let text = String::from_utf8_lossy(body);
    match xml::leaves(&text) {
        Ok(leaves) => {
            let location = format!("JPEG APP1 XMP (segmento #{number})");
            for leaf in leaves {
                let (group, standard) = classify_xmp(&leaf.name);
                let severity = if group == FindingGroup::Gps {
                    RiskLevel::High
                } else {
                    severity_for_field(&leaf.name)
                };
                out.fields.push(raw(
                    group,
                    leaf.name,
                    leaf.value,
                    location.clone(),
                    standard,
                    severity,
                ));
            }
        }
        Err(_) => out
            .limitations
            .push(format!("XMP no válido en el segmento #{number}")),
    }
}

fn read_app13(payload: &[u8], number: usize, out: &mut Extracted) {
    let Some(datasets) = iptc_datasets(payload) else {
        out.limitations
            .push(format!("APP13 #{number} sin datos IPTC-IIM reconocibles"));
        return;
    };
    for (record, dataset, value) in datasets {
        let Some(label) = iptc_label(record, dataset) else {
            continue;
        };
        let severity = match (record, dataset) {
            (2, 80 | 85 | 110 | 116) => RiskLevel::Medium,
            _ => RiskLevel::Low,
        };
        out.fields.push(raw(
            FindingGroup::Iptc,
            format!("IPTC {record}:{dataset} {label}"),
            String::from_utf8_lossy(&value).into_owned(),
            format!("JPEG APP13 IPTC (segmento #{number})"),
            true,
            severity,
        ));
    }
}

fn iptc_label(record: u8, dataset: u8) -> Option<&'static str> {
    match (record, dataset) {
        (2, 5) => Some("Object name"),
        (2, 55) => Some("Date created"),
        (2, 60) => Some("Time created"),
        (2, 80) => Some("By-line (autor)"),
        (2, 85) => Some("By-line title"),
        (2, 90) => Some("City"),
        (2, 101) => Some("Country"),
        (2, 110) => Some("Credit"),
        (2, 116) => Some("Copyright notice"),
        (2, 120) => Some("Caption/Abstract"),
        _ => None,
    }
}

/// Parses the IPTC-IIM datasets stored in the Photoshop 8BIM resource 0x0404.
fn iptc_datasets(payload: &[u8]) -> Option<Vec<(u8, u8, Vec<u8>)>> {
    let body = payload.strip_prefix(PHOTOSHOP_HEADER)?;
    let mut found = Vec::new();
    let mut pos = 0usize;
    while pos + 12 <= body.len() && &body[pos..pos + 4] == b"8BIM" {
        let resource_id = u16::from_be_bytes([body[pos + 4], body[pos + 5]]);
        let name_len = usize::from(*body.get(pos + 6)?);
        let mut cursor = pos + 7 + name_len;
        if (1 + name_len) % 2 == 1 {
            cursor += 1;
        }
        let size_bytes = body.get(cursor..cursor + 4)?;
        let size = u32::from_be_bytes([size_bytes[0], size_bytes[1], size_bytes[2], size_bytes[3]]);
        let size = usize::try_from(size).ok()?;
        cursor += 4;
        let end = cursor.checked_add(size)?;
        let resource = body.get(cursor..end)?;
        if resource_id == 0x0404 {
            found.extend(iim_records(resource));
        }
        pos = end + (size % 2);
    }
    Some(found)
}

fn iim_records(data: &[u8]) -> Vec<(u8, u8, Vec<u8>)> {
    let mut found = Vec::new();
    let mut pos = 0usize;
    while pos + 5 <= data.len() && data[pos] == 0x1C {
        let record = data[pos + 1];
        let dataset = data[pos + 2];
        let size = u16::from_be_bytes([data[pos + 3], data[pos + 4]]);
        pos += 5;
        if size & 0x8000 != 0 {
            break;
        }
        let end = pos + usize::from(size);
        if end > data.len() {
            break;
        }
        found.push((record, dataset, data[pos..end].to_vec()));
        pos = end;
    }
    found
}

/// Produces a clean JPEG: same image data, without the removable segments and trailing bytes.
pub fn clean(data: &[u8]) -> Result<(Vec<u8>, Vec<RemovalItem>), String> {
    let layout = layout(data);
    let eoi_end = layout
        .eoi_end
        .ok_or_else(|| "el JPEG no tiene marcador EOI".to_string())?;
    let mut out = vec![0xFF, 0xD8];
    let mut removals = Vec::new();
    for (index, segment) in layout.segments.iter().enumerate() {
        let payload = &data[segment.payload_start..segment.payload_end];
        if let Some((kind, label)) = removal_kind(segment.marker, payload) {
            removals.push(RemovalItem {
                kind: kind.to_string(),
                label: label.to_string(),
                location: format!("segmento #{} (desplazamiento {})", index + 1, segment.start),
                bytes: (segment.end - segment.start) as u64,
            });
            continue;
        }
        out.extend_from_slice(&data[segment.start..segment.end]);
    }
    out.extend_from_slice(&data[eoi_end - 2..eoi_end]);
    if let Some(item) = trailing_removal(data.len(), eoi_end) {
        removals.push(item);
    }
    Ok((out, removals))
}
