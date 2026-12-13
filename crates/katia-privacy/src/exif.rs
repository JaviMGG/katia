//! EXIF reading through `kamadak-exif` (read-only). Covers TIFF, JPEG APP1, PNG eXIf and
//! HEIF/AVIF containers. GPS coordinates are converted from degrees/minutes/seconds to decimal.

use std::io::Cursor;

use exif::{Context, Exif, In, Reader, Tag, Value};
use katia_core::result::RiskLevel;

use crate::extract::{Extracted, raw, severity_for_field};
use crate::model::FindingGroup;
use crate::util::truncate_chars;

/// Longest value kept per field. Longer values (thumbnails, maker notes) are truncated.
const MAX_VALUE_CHARS: usize = 200;

/// Parses a raw TIFF-structured EXIF block (the payload of a JPEG APP1 after `Exif\0\0`).
pub fn parse_tiff_block(block: Vec<u8>) -> Option<Exif> {
    Reader::new().read_raw(block).ok()
}

/// Parses an EXIF container (TIFF, JPEG, HEIF/AVIF, PNG, WebP) from bytes.
pub fn parse_container(data: &[u8]) -> Option<Exif> {
    let mut cursor = Cursor::new(data);
    Reader::new().read_from_container(&mut cursor).ok()
}

/// Adds every EXIF field and the decoded GPS coordinates to `out`.
pub fn collect(exif: &Exif, location: &str, out: &mut Extracted) {
    for field in exif.fields() {
        let name = field.tag.to_string();
        let gps = field.tag.context() == Context::Gps;
        let group = if gps {
            FindingGroup::Gps
        } else {
            FindingGroup::Exif
        };
        let severity = if gps {
            RiskLevel::High
        } else {
            severity_for_field(&name)
        };
        let ifd = if field.ifd_num == In::THUMBNAIL {
            " / miniatura (IFD1)"
        } else {
            ""
        };
        let value = truncate_chars(&field.display_value().to_string(), MAX_VALUE_CHARS);
        out.fields.push(raw(
            group,
            name,
            value,
            format!("{location}{ifd}"),
            true,
            severity,
        ));
    }

    if let Some((lat, lon)) = gps_decimal(exif) {
        out.fields.push(raw(
            FindingGroup::Gps,
            "GPSLatitude/GPSLongitude (decimal)",
            format!("{lat:.6}, {lon:.6}"),
            location.to_string(),
            true,
            RiskLevel::High,
        ));
    }
}

/// Decimal coordinates from the primary GPS IFD, or `None` when absent or invalid.
pub fn gps_decimal(exif: &Exif) -> Option<(f64, f64)> {
    let lat = dms_to_degrees(exif, Tag::GPSLatitude, Tag::GPSLatitudeRef, ['S', 'N'])?;
    let lon = dms_to_degrees(exif, Tag::GPSLongitude, Tag::GPSLongitudeRef, ['W', 'E'])?;
    if !lat.is_finite() || !lon.is_finite() || lat.abs() > 90.0 || lon.abs() > 180.0 {
        return None;
    }
    Some((lat, lon))
}

fn dms_to_degrees(exif: &Exif, value_tag: Tag, ref_tag: Tag, signs: [char; 2]) -> Option<f64> {
    let field = exif.get_field(value_tag, In::PRIMARY)?;
    let Value::Rational(parts) = &field.value else {
        return None;
    };
    if parts.len() < 3 || parts.iter().take(3).any(|r| r.denom == 0) {
        return None;
    }
    let degrees = parts[0].to_f64() + parts[1].to_f64() / 60.0 + parts[2].to_f64() / 3600.0;
    let reference = exif
        .get_field(ref_tag, In::PRIMARY)
        .and_then(|f| match &f.value {
            Value::Ascii(values) => values.first().and_then(|v| v.first()).copied(),
            _ => None,
        })
        .map(char::from)?;
    if reference == signs[0] {
        Some(-degrees)
    } else if reference == signs[1] {
        Some(degrees)
    } else {
        None
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Builds a little-endian TIFF block with IFD0 (Make, Artist, GPS pointer) and a GPS IFD.
    pub fn sample_tiff(lat: (u32, u32, u32), lon: (u32, u32, u32)) -> Vec<u8> {
        let mut buf: Vec<u8> = b"II*\0".to_vec();
        buf.extend_from_slice(&8u32.to_le_bytes()); // IFD0 at offset 8
        let ifd0_entries = 3u16;
        let ifd0_size = 2 + 12 * u32::from(ifd0_entries) + 4;
        let gps_ifd_offset = 8 + ifd0_size;
        let data_start = gps_ifd_offset + 2 + 12 * 4 + 4; // GPS IFD has 4 entries
        let make = b"ACME\0".to_vec();
        let artist = b"Ana Lopez\0".to_vec();
        let make_offset = data_start;
        let artist_offset = make_offset + make.len() as u32;
        let mut lat_data = Vec::new();
        for value in [lat.0, lat.1, lat.2] {
            lat_data.extend_from_slice(&value.to_le_bytes());
            lat_data.extend_from_slice(&1u32.to_le_bytes());
        }
        let mut lon_data = Vec::new();
        for value in [lon.0, lon.1, lon.2] {
            lon_data.extend_from_slice(&value.to_le_bytes());
            lon_data.extend_from_slice(&1u32.to_le_bytes());
        }
        let lat_offset = artist_offset + artist.len() as u32;
        let lon_offset = lat_offset + lat_data.len() as u32;

        let entry = |tag: u16, typ: u16, count: u32, value: u32| {
            let mut e = Vec::new();
            e.extend_from_slice(&tag.to_le_bytes());
            e.extend_from_slice(&typ.to_le_bytes());
            e.extend_from_slice(&count.to_le_bytes());
            e.extend_from_slice(&value.to_le_bytes());
            e
        };
        // IFD0: Make (0x010F), Artist (0x013B), GPSInfo (0x8825)
        buf.extend_from_slice(&ifd0_entries.to_le_bytes());
        buf.extend(entry(0x010F, 2, make.len() as u32, make_offset));
        buf.extend(entry(0x013B, 2, artist.len() as u32, artist_offset));
        buf.extend(entry(0x8825, 4, 1, gps_ifd_offset));
        buf.extend_from_slice(&0u32.to_le_bytes());
        // GPS IFD: LatRef (1), Lat (2), LonRef (3), Lon (4)
        buf.extend_from_slice(&4u16.to_le_bytes());
        buf.extend(entry(0x0001, 2, 2, u32::from_le_bytes([b'N', 0, 0, 0])));
        buf.extend(entry(0x0002, 5, 3, lat_offset));
        buf.extend(entry(0x0003, 2, 2, u32::from_le_bytes([b'E', 0, 0, 0])));
        buf.extend(entry(0x0004, 5, 3, lon_offset));
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend(make);
        buf.extend(artist);
        buf.extend(lat_data);
        buf.extend(lon_data);
        buf
    }

    #[test]
    fn reads_fields_and_decimal_gps() {
        let block = sample_tiff((41, 24, 0), (2, 10, 0));
        let exif = parse_tiff_block(block).expect("parses synthetic TIFF");
        let mut out = Extracted::default();
        collect(&exif, "test", &mut out);
        assert!(
            out.fields
                .iter()
                .any(|f| f.field == "Make" && f.value.contains("ACME"))
        );
        assert!(out.fields.iter().any(|f| f.field == "Artist" && f.standard));
        let coords = out
            .fields
            .iter()
            .find(|f| f.field.contains("decimal"))
            .expect("coordinates present");
        assert_eq!(coords.group, FindingGroup::Gps);
        assert_eq!(coords.severity, RiskLevel::High);
        assert!(coords.value.starts_with("41.400000, 2.166667"));
        let (lat, lon) = gps_decimal(&exif).expect("decimal coordinates");
        assert!((lat - 41.4).abs() < 1e-6);
        assert!((lon - 2.166_666).abs() < 1e-4);
    }
}
