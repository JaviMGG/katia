//! Synthetic fixtures generated inside the tests. No external samples are used.

use std::io::{Cursor, Write};

use flate2::Compression;
use flate2::write::ZlibEncoder;

use crate::exif::tests::sample_tiff;
use crate::util::crc32;

/// One PNG chunk with a correct CRC.
pub fn png_chunk(kind: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_input = kind.to_vec();
    crc_input.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
    out
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    let _ = encoder.write_all(data);
    encoder.finish().unwrap_or_default()
}

/// XMP packet with a creator, a camera model and an EXIF GPS attribute.
pub fn xmp_packet() -> String {
    concat!(
        r#"<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">"#,
        r#"<rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:xmp="http://ns.adobe.com/xap/1.0/" "#,
        r#"xmlns:exif="http://ns.adobe.com/exif/1.0/" xmp:CreatorTool="Camera 9" exif:GPSLatitude="41,24.0N">"#,
        r#"<dc:creator><rdf:Seq><rdf:li>Ana Lopez</rdf:li></rdf:Seq></dc:creator>"#,
        r#"</rdf:Description></rdf:RDF></x:xmpmeta>"#
    )
    .to_string()
}

/// JPEG with JFIF, EXIF (GPS, Make, Artist), XMP, IPTC in APP13, a COM comment, a scan with
/// byte stuffing and an RST marker, EOI and 5 trailing bytes.
pub fn sample_jpeg() -> Vec<u8> {
    let mut out = vec![0xFF, 0xD8];

    // APP0 JFIF (kept)
    let jfif = b"JFIF\0\x01\x01\x00\x00\x01\x00\x01\x00\x00";
    push_segment(&mut out, 0xE0, jfif);

    // APP1 EXIF
    let mut exif_payload = b"Exif\0\0".to_vec();
    exif_payload.extend(sample_tiff((41, 24, 0), (2, 10, 0)));
    push_segment(&mut out, 0xE1, &exif_payload);

    // APP1 XMP
    let mut xmp_payload = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
    xmp_payload.extend_from_slice(xmp_packet().as_bytes());
    push_segment(&mut out, 0xE1, &xmp_payload);

    // APP13 Photoshop with IPTC-IIM records 2:80 and 2:116
    let mut iim = vec![0x1C, 0x02, 0x50, 0x00, 0x09];
    iim.extend_from_slice(b"Ana Lopez");
    iim.extend_from_slice(&[0x1C, 0x02, 0x74, 0x00, 0x0D]);
    iim.extend_from_slice(b"(c) Ana Lopez");
    let mut photoshop = b"Photoshop 3.0\0".to_vec();
    photoshop.extend_from_slice(b"8BIM");
    photoshop.extend_from_slice(&0x0404u16.to_be_bytes());
    photoshop.extend_from_slice(&[0x00, 0x00]); // empty pascal name, padded to even length
    photoshop.extend_from_slice(&(iim.len() as u32).to_be_bytes());
    photoshop.extend_from_slice(&iim);
    if iim.len() % 2 == 1 {
        photoshop.push(0);
    }
    push_segment(&mut out, 0xED, &photoshop);

    // COM comment
    push_segment(&mut out, 0xFE, b"tomado en casa");

    // DQT and SOF0 (opaque to the cleaner, kept)
    push_segment(&mut out, 0xDB, &[0u8; 65]);
    push_segment(
        &mut out,
        0xC0,
        &[0x08, 0x00, 0x08, 0x00, 0x08, 0x01, 0x01, 0x11, 0x00],
    );

    // SOS header, then entropy data with a stuffed 0xFF00 and an RST0 marker
    push_segment(&mut out, 0xDA, &[0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
    out.extend_from_slice(&[0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56, 0x78]);

    out.extend_from_slice(&[0xFF, 0xD9]);
    out.extend_from_slice(b"TRAIL");
    out
}

fn push_segment(out: &mut Vec<u8>, marker: u8, payload: &[u8]) {
    out.extend_from_slice(&[0xFF, marker]);
    out.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

/// PNG with IHDR, tEXt Author, zTXt Software (compressed), iTXt XMP, eXIf, IDAT and IEND.
pub fn sample_png() -> Vec<u8> {
    let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    out.extend(png_chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
    out.extend(png_chunk(b"tEXt", b"Author\0Juan Perez"));
    let mut ztxt = b"Software\0\0".to_vec();
    ztxt.extend(zlib(b"KATIA Camera 3.1"));
    out.extend(png_chunk(b"zTXt", &ztxt));
    let mut itxt = b"XML:com.adobe.xmp\0\0\0\0\0".to_vec();
    itxt.extend_from_slice(xmp_packet().as_bytes());
    out.extend(png_chunk(b"iTXt", &itxt));
    out.extend(png_chunk(b"eXIf", &sample_tiff((41, 24, 0), (2, 10, 0))));
    out.extend(png_chunk(b"IDAT", &zlib(&[0u8, 1, 2, 3])));
    out.extend(png_chunk(b"IEND", &[]));
    out
}

/// OOXML package (ZIP) with [Content_Types].xml, docProps/core.xml and docProps/app.xml.
pub fn sample_ooxml() -> Vec<u8> {
    let mut buffer = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut buffer);
        let options = zip::write::SimpleFileOptions::default();
        let parts: [(&str, &[u8]); 3] = [
            ("[Content_Types].xml", b"<Types/>"),
            (
                "docProps/core.xml",
                br#"<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/"><dc:title>Informe</dc:title><dc:creator>Ana Lopez</dc:creator><cp:lastModifiedBy>Ana Lopez</cp:lastModifiedBy><dcterms:created xsi:type="dcterms:W3CDTF" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">2024-03-01T10:00:00Z</dcterms:created></cp:coreProperties>"#,
            ),
            (
                "docProps/app.xml",
                br#"<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Application>Microsoft Office Word</Application><Company>ACME Corp</Company></Properties>"#,
            ),
        ];
        for (name, content) in parts {
            if writer.start_file(name, options).is_ok() {
                let _ = writer.write_all(content);
            }
        }
        let _ = writer.finish();
    }
    buffer.into_inner()
}
