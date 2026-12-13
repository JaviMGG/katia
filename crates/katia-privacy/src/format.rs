//! Format detection by magic bytes. File extensions are never trusted.

use std::io::Cursor;

use crate::model::FileFormat;

/// Detects the format of `data`. OOXML needs a ZIP central directory check: a ZIP file is
/// only OOXML when it contains `[Content_Types].xml`.
pub fn detect(data: &[u8]) -> FileFormat {
    if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return FileFormat::Jpeg;
    }
    if data.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return FileFormat::Png;
    }
    if data.starts_with(b"II*\0") || data.starts_with(b"MM\0*") {
        return FileFormat::Tiff;
    }
    if data.len() >= 12 && data.get(4..8) == Some(b"ftyp") {
        let brand = data.get(8..12).unwrap_or_default();
        const HEIF_BRANDS: &[&[u8]] = &[
            b"heic", b"heix", b"hevc", b"heim", b"heis", b"mif1", b"msf1", b"avif", b"avis",
        ];
        if HEIF_BRANDS.contains(&brand) {
            return FileFormat::Heif;
        }
    }
    if data.starts_with(b"%PDF-") {
        return FileFormat::Pdf;
    }
    if data.starts_with(b"PK\x03\x04") && is_ooxml(data) {
        return FileFormat::Ooxml;
    }
    FileFormat::Unsupported
}

fn is_ooxml(data: &[u8]) -> bool {
    match zip::ZipArchive::new(Cursor::new(data)) {
        Ok(mut archive) => archive.by_name("[Content_Types].xml").is_ok(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_by_magic_not_extension() {
        assert_eq!(detect(&[0xFF, 0xD8, 0xFF, 0xE0]), FileFormat::Jpeg);
        assert_eq!(
            detect(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]),
            FileFormat::Png
        );
        assert_eq!(detect(b"II*\0\x08\0\0\0"), FileFormat::Tiff);
        assert_eq!(detect(b"\0\0\0\x18ftypheic\0\0"), FileFormat::Heif);
        assert_eq!(detect(b"%PDF-1.7\n"), FileFormat::Pdf);
        assert_eq!(detect(b"just text"), FileFormat::Unsupported);
    }

    #[test]
    fn plain_zip_is_not_ooxml() {
        let mut buffer = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut buffer);
            let options = zip::write::SimpleFileOptions::default();
            let started = writer.start_file("notes.txt", options);
            assert!(started.is_ok());
            let written = std::io::Write::write_all(&mut writer, b"hola");
            assert!(written.is_ok());
            assert!(writer.finish().is_ok());
        }
        assert_eq!(detect(&buffer.into_inner()), FileFormat::Unsupported);
    }
}
