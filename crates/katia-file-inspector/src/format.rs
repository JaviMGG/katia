//! Format identification by magic bytes, comparison with the declared extension, and file name anomalies.
//!
//! This module is PUBLIC and is reused by the malware-analysis module.
//!
//! Signature table (offsets from the start of the file):
//!
//! | Format      | Signature                                                        |
//! |-------------|------------------------------------------------------------------|
//! | `Pe`        | `MZ` at 0 and `PE\0\0` at the offset stored in `u32le` at 0x3C  |
//! | `DosMz`     | `MZ` at 0 without a valid PE header                              |
//! | `Elf`       | `7F 45 4C 46`                                                     |
//! | `MachO`     | `FE ED FA CE`, `FE ED FA CF`, `CE FA ED FE`, `CF FA ED FE`        |
//! | `MachOFat`  | `CA FE BA BE` followed by a big-endian count `<= 20`             |
//! | `JavaClass` | `CA FE BA BE` with a larger count (Java class files share the magic) |
//! | `Zip`       | `PK 03 04`, `PK 05 06` or `PK 07 08`                             |
//! | `Pdf`       | `%PDF-`                                                          |
//! | `OleCfb`    | `D0 CF 11 E0 A1 B1 1A E1` (legacy Office, MSI)                   |
//! | `Lnk`       | `4C 00 00 00 01 14 02 00` (Windows shortcut)                     |
//! | `Png`       | `89 50 4E 47 0D 0A 1A 0A`                                        |
//! | `Jpeg`      | `FF D8 FF`                                                       |
//! | `Gif`       | `GIF87a` or `GIF89a`                                             |
//! | `Gzip`      | `1F 8B`                                                          |
//! | `SevenZip`  | `37 7A BC AF 27 1C`                                              |
//! | `Rar`       | `52 61 72 21 1A 07`                                              |
//! | `Bzip2`     | `BZh` followed by `1`..`9`                                       |
//! | `Rtf`       | `{\rtf`                                                          |
//! | `Tar`       | `ustar` at offset 257                                            |
//! | `Text`      | No signature above, and the leading bytes are mostly printable text (or UTF-16 BOM) |
//! | `Binary`    | No signature above and not text                                  |
//! | `Empty`     | Zero bytes                                                       |
//!
//! Detection only looks at the bytes given. Callers that hold the whole file pass all of it, so the
//! PE header offset can be verified.

use katia_core::result::{Evidence, Indicator, RiskLevel};
use serde::{Deserialize, Serialize};

use crate::util::{evidence, heuristic};

/// File format identified from its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileFormat {
    Pe,
    DosMz,
    Elf,
    MachO,
    MachOFat,
    Zip,
    Pdf,
    OleCfb,
    Lnk,
    Png,
    Jpeg,
    Gif,
    Gzip,
    SevenZip,
    Rar,
    Bzip2,
    Rtf,
    JavaClass,
    Tar,
    Text,
    Binary,
    Empty,
}

impl FileFormat {
    /// Whether the format is a directly executable or loadable program or an executable shortcut.
    pub fn is_executable(self) -> bool {
        matches!(
            self,
            Self::Pe | Self::DosMz | Self::Elf | Self::MachO | Self::MachOFat | Self::Lnk
        )
    }

    /// Short human-readable name in Spanish, used in the UI.
    pub fn label(self) -> &'static str {
        match self {
            Self::Pe => "PE (ejecutable de Windows)",
            Self::DosMz => "MZ (ejecutable DOS)",
            Self::Elf => "ELF (ejecutable Linux)",
            Self::MachO => "Mach-O (ejecutable macOS)",
            Self::MachOFat => "Mach-O universal (macOS)",
            Self::Zip => "ZIP (contenedor ZIP u OOXML/JAR/APK)",
            Self::Pdf => "PDF",
            Self::OleCfb => "OLE/CFB (Office antiguo o MSI)",
            Self::Lnk => "Acceso directo de Windows (LNK)",
            Self::Png => "PNG",
            Self::Jpeg => "JPEG",
            Self::Gif => "GIF",
            Self::Gzip => "GZIP",
            Self::SevenZip => "7z",
            Self::Rar => "RAR",
            Self::Bzip2 => "BZIP2",
            Self::Rtf => "RTF",
            Self::JavaClass => "Clase Java",
            Self::Tar => "TAR",
            Self::Text => "Texto",
            Self::Binary => "Binario sin firma conocida",
            Self::Empty => "Vacío",
        }
    }
}

/// Identifies the format of `bytes` (a prefix of the file is enough except for PE header validation).
pub fn detect_format(bytes: &[u8]) -> FileFormat {
    if bytes.is_empty() {
        return FileFormat::Empty;
    }
    if bytes.starts_with(b"MZ") {
        return if pe_header_present(bytes) {
            FileFormat::Pe
        } else {
            FileFormat::DosMz
        };
    }
    if bytes.starts_with(&[0x7F, b'E', b'L', b'F']) {
        return FileFormat::Elf;
    }
    const MACHO_MAGICS: [[u8; 4]; 4] = [
        [0xFE, 0xED, 0xFA, 0xCE],
        [0xFE, 0xED, 0xFA, 0xCF],
        [0xCE, 0xFA, 0xED, 0xFE],
        [0xCF, 0xFA, 0xED, 0xFE],
    ];
    if MACHO_MAGICS.iter().any(|magic| bytes.starts_with(magic)) {
        return FileFormat::MachO;
    }
    if bytes.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) {
        let count = bytes
            .get(4..8)
            .and_then(|raw| <[u8; 4]>::try_from(raw).ok())
            .map(u32::from_be_bytes);
        return match count {
            Some(n) if (1..=20).contains(&n) => FileFormat::MachOFat,
            _ => FileFormat::JavaClass,
        };
    }
    if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
    {
        return FileFormat::Zip;
    }
    if bytes.starts_with(b"%PDF-") {
        return FileFormat::Pdf;
    }
    if bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return FileFormat::OleCfb;
    }
    if bytes.starts_with(&[0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00]) {
        return FileFormat::Lnk;
    }
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return FileFormat::Png;
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return FileFormat::Jpeg;
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return FileFormat::Gif;
    }
    if bytes.starts_with(&[0x1F, 0x8B]) {
        return FileFormat::Gzip;
    }
    if bytes.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return FileFormat::SevenZip;
    }
    if bytes.starts_with(b"Rar!\x1A\x07") {
        return FileFormat::Rar;
    }
    if bytes.len() >= 4 && bytes.starts_with(b"BZh") && (b'1'..=b'9').contains(&bytes[3]) {
        return FileFormat::Bzip2;
    }
    if bytes.starts_with(b"{\\rtf") {
        return FileFormat::Rtf;
    }
    if bytes.get(257..262) == Some(b"ustar".as_slice()) {
        return FileFormat::Tar;
    }
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) || looks_textual(bytes)
    {
        return FileFormat::Text;
    }
    FileFormat::Binary
}

/// Whether `bytes` contains a valid `PE\0\0` signature at the offset given by `e_lfanew`.
fn pe_header_present(bytes: &[u8]) -> bool {
    let Some(raw) = bytes.get(0x3C..0x40) else {
        return false;
    };
    let Ok(raw) = <[u8; 4]>::try_from(raw) else {
        return false;
    };
    let offset = u32::from_le_bytes(raw) as usize;
    if offset < 0x40 {
        return false;
    }
    bytes.get(offset..offset + 4) == Some(b"PE\0\0".as_slice())
}

/// Heuristic: no NUL bytes in the first 4 KiB and at least 95% printable or common whitespace.
fn looks_textual(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(4096)];
    if sample.contains(&0) {
        return false;
    }
    let printable = sample
        .iter()
        .filter(|&&b| (0x20..=0x7E).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r') || b >= 0x80)
        .count();
    printable * 100 >= sample.len() * 95
}

/// Expected formats for a declared extension (lowercase, without dot). `None` means "no expectation".
pub fn expected_formats(extension: &str) -> Option<&'static [FileFormat]> {
    use FileFormat::*;
    let expected: &'static [FileFormat] = match extension.to_ascii_lowercase().as_str() {
        "exe" | "dll" | "sys" | "scr" | "ocx" | "cpl" | "drv" => &[Pe, DosMz],
        "com" => &[DosMz, Binary],
        "elf" | "so" | "ko" => &[Elf],
        "dylib" | "bundle" => &[MachO, MachOFat],
        "zip" | "jar" | "apk" | "vsix" | "epub" | "docx" | "docm" | "xlsx" | "xlsm" | "pptx"
        | "pptm" | "odt" | "ods" | "odp" => &[Zip],
        "pdf" => &[Pdf],
        "doc" | "xls" | "ppt" | "msi" | "msg" => &[OleCfb],
        "lnk" => &[Lnk],
        "png" => &[Png],
        "jpg" | "jpeg" => &[Jpeg],
        "gif" => &[Gif],
        "gz" | "tgz" => &[Gzip],
        "7z" => &[SevenZip],
        "rar" => &[Rar],
        "bz2" => &[Bzip2],
        "rtf" => &[Rtf],
        "tar" => &[Tar],
        "txt" | "ps1" | "psm1" | "js" | "vbs" | "vbe" | "jse" | "wsf" | "hta" | "bat" | "cmd"
        | "sh" | "py" | "pl" | "reg" => &[Text],
        _ => return None,
    };
    Some(expected)
}

/// Declared extension compared with the detected content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormatCheck {
    /// Declared extension in lowercase, if any.
    pub declared_extension: Option<String>,
    pub detected: FileFormat,
    /// Formats expected for the declared extension. Empty when there is no expectation.
    pub expected: Vec<FileFormat>,
    /// True when the content does not match a declared extension that has an expectation.
    pub mismatch: bool,
}

/// Compares the detected format with the extension of `file_name`.
pub fn check_format(file_name: &str, detected: FileFormat) -> FormatCheck {
    let declared_extension = extension_of(file_name);
    let expected: Vec<FileFormat> = declared_extension
        .as_deref()
        .and_then(expected_formats)
        .map(<[FileFormat]>::to_vec)
        .unwrap_or_default();
    let mismatch =
        !expected.is_empty() && detected != FileFormat::Empty && !expected.contains(&detected);
    FormatCheck {
        declared_extension,
        detected,
        expected,
        mismatch,
    }
}

/// Heuristic indicator for a format mismatch. Severity is High when executable content is disguised.
pub fn mismatch_indicator(check: &FormatCheck) -> Option<Indicator> {
    if !check.mismatch {
        return None;
    }
    let extension = check.declared_extension.clone().unwrap_or_default();
    let severity = if check.detected.is_executable() {
        RiskLevel::High
    } else {
        RiskLevel::Medium
    };
    let title = if check.detected.is_executable() {
        "Contenido ejecutable con extensión de otro tipo"
    } else {
        "La extensión no coincide con el formato real"
    };
    Some(heuristic(
        "format_mismatch",
        title,
        format!(
            "La extensión .{extension} espera otro formato, pero el contenido es {}.",
            check.detected.label()
        ),
        severity,
        vec![
            evidence(
                "Extensión declarada",
                format!(".{extension}"),
                "local:format",
            ),
            evidence("Formato detectado", check.detected.label(), "local:format"),
        ],
    ))
}

/// Anomalies in the file name itself: double executable extensions and bidi override characters.
pub fn name_anomalies(file_name: &str) -> Vec<Indicator> {
    let mut out = Vec::new();
    if file_name
        .chars()
        .any(|c| matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'))
    {
        out.push(heuristic(
            "name_bidi_control",
            "Nombre con caracteres de control de dirección",
            "El nombre contiene caracteres bidireccionales que pueden ocultar la extensión real.",
            RiskLevel::High,
            vec![Evidence {
                label: "Nombre".into(),
                value: file_name.escape_unicode().to_string(),
                source: "local:name".into(),
            }],
        ));
    }
    let parts: Vec<&str> = file_name.split('.').collect();
    if parts.len() >= 3 {
        let last = parts[parts.len() - 1].trim().to_ascii_lowercase();
        let previous = parts[parts.len() - 2].trim().to_ascii_lowercase();
        if EXECUTABLE_EXTENSIONS.contains(&last.as_str())
            && DOCUMENT_EXTENSIONS.contains(&previous.as_str())
        {
            out.push(heuristic(
                "double_extension",
                "Doble extensión con extensión ejecutable final",
                "El nombre aparenta ser un documento o imagen, pero termina en una extensión ejecutable.",
                RiskLevel::High,
                vec![evidence("Extensiones", format!("{previous}.{last}"), "local:name")],
            ));
        }
    }
    out
}

/// Extensions that run code or open with an executing shell when double-clicked.
const EXECUTABLE_EXTENSIONS: &[&str] = &[
    "exe", "scr", "com", "bat", "cmd", "ps1", "js", "vbs", "vbe", "jse", "wsf", "hta", "lnk",
    "msi", "dll", "jar", "pif", "reg", "sh", "app",
];

/// Extensions that users expect to be passive documents or media.
const DOCUMENT_EXTENSIONS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "txt", "jpg", "jpeg", "png", "gif",
    "mp4", "mp3", "zip",
];

/// Lowercase extension of a file name, without the dot. `None` when there is no extension.
pub fn extension_of(file_name: &str) -> Option<String> {
    let (stem, ext) = file_name.rsplit_once('.')?;
    if stem.is_empty() || ext.is_empty() {
        return None;
    }
    Some(ext.trim().to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pe_bytes() -> Vec<u8> {
        let mut data = vec![0u8; 0x100];
        data[0..2].copy_from_slice(b"MZ");
        data[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        data[0x80..0x84].copy_from_slice(b"PE\0\0");
        data
    }

    #[test]
    fn detects_common_signatures() {
        assert_eq!(detect_format(&pe_bytes()), FileFormat::Pe);
        assert_eq!(detect_format(b"MZ\x90\x00"), FileFormat::DosMz);
        assert_eq!(detect_format(b"\x7FELF\x02\x01"), FileFormat::Elf);
        assert_eq!(
            detect_format(&[0xCF, 0xFA, 0xED, 0xFE, 0, 0]),
            FileFormat::MachO
        );
        assert_eq!(
            detect_format(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 2]),
            FileFormat::MachOFat
        );
        assert_eq!(
            detect_format(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52]),
            FileFormat::JavaClass
        );
        assert_eq!(detect_format(b"PK\x03\x04rest"), FileFormat::Zip);
        assert_eq!(detect_format(b"%PDF-1.7\n"), FileFormat::Pdf);
        assert_eq!(detect_format(b"hello world\n"), FileFormat::Text);
        assert_eq!(
            detect_format(&[0u8, 1, 2, 3, 0xFF, 0xFE]),
            FileFormat::Binary
        );
        assert_eq!(detect_format(&[]), FileFormat::Empty);
    }

    #[test]
    fn mz_without_valid_pe_offset_is_dos() {
        let mut data = pe_bytes();
        data[0x80..0x84].copy_from_slice(b"XX\0\0");
        assert_eq!(detect_format(&data), FileFormat::DosMz);
        // Truncated header: must not panic.
        assert_eq!(detect_format(b"MZ"), FileFormat::DosMz);
    }

    #[test]
    fn executable_disguised_as_pdf_is_mismatch() {
        let check = check_format("invoice.pdf", FileFormat::Pe);
        assert!(check.mismatch);
        let indicator = mismatch_indicator(&check).expect("indicator");
        assert_eq!(indicator.severity, RiskLevel::High);
        assert_eq!(
            indicator.confidence,
            katia_core::result::Confidence::Heuristic
        );
    }

    #[test]
    fn matching_extension_and_unknown_extension_are_not_mismatch() {
        assert!(!check_format("report.pdf", FileFormat::Pdf).mismatch);
        assert!(!check_format("archive.bin", FileFormat::Pe).mismatch);
        assert!(!check_format("empty.pdf", FileFormat::Empty).mismatch);
    }

    #[test]
    fn name_anomalies_detected() {
        let double = name_anomalies("factura.pdf.exe");
        assert!(double.iter().any(|i| i.id == "double_extension"));
        let bidi = name_anomalies("doc\u{202E}fdp.exe");
        assert!(bidi.iter().any(|i| i.id == "name_bidi_control"));
        assert!(name_anomalies("notes.txt").is_empty());
    }

    #[test]
    fn extension_parsing() {
        assert_eq!(extension_of("A.PDF").as_deref(), Some("pdf"));
        assert_eq!(extension_of(".bashrc"), None);
        assert_eq!(extension_of("noext"), None);
    }
}
