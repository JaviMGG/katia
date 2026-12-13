//! ZIP-based containers (ZIP, OOXML documents, JAR, APK) analyzed WITHOUT extraction to disk.
//!
//! Crate: `zip` 9 (read-only use of `ZipArchive`; deflate decoder only).
//!
//! Safety model:
//! - Metadata pass first (no decompression): entry count, names, encryption, symlinks, declared sizes.
//!   If the declared total exceeds `max_total_uncompressed`, nothing is decompressed.
//! - Decompression pass streams each entry into a counting sink with a shared byte budget
//!   (`max_total_uncompressed`), so the real size is measured and bombs are stopped at the budget.
//! - Nested archives are analyzed in memory up to `max_depth` and `max_nested_bytes`; they share the
//!   same remaining budget.
//! - Names are checked for path traversal (`..`, absolute, drive letters). Nothing is written.

use std::io::{self, Cursor, Read, Write};
use std::time::Instant;

use katia_core::result::{Indicator, RiskLevel};
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

use crate::util::{deadline_passed, evidence, heuristic};

/// Limits applied to one archive analysis (nested archives inherit the remaining budget).
#[derive(Debug, Clone, Copy)]
pub struct ArchiveLimits {
    pub max_entries: usize,
    pub max_total_uncompressed: u64,
    /// Compression ratio (uncompressed / compressed) above which an entry is suspicious.
    pub max_ratio: f64,
    pub max_depth: u32,
    pub max_nested_bytes: u64,
    pub deadline: Option<Instant>,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_entries: 5000,
            max_total_uncompressed: 256 * 1024 * 1024,
            max_ratio: 100.0,
            max_depth: 2,
            max_nested_bytes: 16 * 1024 * 1024,
            deadline: None,
        }
    }
}

/// Entries under this size are never reported for ratio (tiny files compress extremely well).
const RATIO_MIN_BYTES: u64 = 1024 * 1024;
/// Maximum findings kept per report (counts stay exact).
const MAX_FINDINGS: usize = 100;

/// Kind of ZIP-based container, inferred from entry names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveFlavor {
    Plain,
    Ooxml,
    Jar,
    Apk,
}

/// One named finding about an entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryFinding {
    /// One of: `encrypted`, `unsupported`, `traversal`, `symlink`, `executable`, `macro`, `high_ratio`,
    /// `duplicate`.
    pub kind: String,
    pub name: String,
}

/// Result of analyzing a ZIP-based container.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArchiveReport {
    pub depth: u32,
    pub entry_name: Option<String>,
    /// False when the central directory could not be read.
    pub readable: bool,
    pub flavor: ArchiveFlavor,
    pub entries_total: u64,
    pub entries_inspected: u64,
    /// Bytes actually decompressed (measured, not declared).
    pub total_uncompressed_bytes: u64,
    /// Sum of declared uncompressed sizes from the directory.
    pub declared_uncompressed_bytes: u64,
    pub max_observed_ratio: Option<f64>,
    pub encrypted_count: u64,
    pub unsupported_count: u64,
    pub traversal_count: u64,
    pub symlink_count: u64,
    pub executable_count: u64,
    pub macro_count: u64,
    pub high_ratio_count: u64,
    pub duplicate_names: bool,
    /// Decompression budget exhausted or declared size above the limit (zip bomb suspicion).
    pub bomb_suspected: bool,
    /// Human-readable descriptions of limits reached.
    pub limits_hit: Vec<String>,
    pub findings: Vec<EntryFinding>,
    pub nested: Vec<ArchiveReport>,
}

impl ArchiveReport {
    fn empty(depth: u32, entry_name: Option<String>) -> Self {
        Self {
            depth,
            entry_name,
            readable: true,
            flavor: ArchiveFlavor::Plain,
            entries_total: 0,
            entries_inspected: 0,
            total_uncompressed_bytes: 0,
            declared_uncompressed_bytes: 0,
            max_observed_ratio: None,
            encrypted_count: 0,
            unsupported_count: 0,
            traversal_count: 0,
            symlink_count: 0,
            executable_count: 0,
            macro_count: 0,
            high_ratio_count: 0,
            duplicate_names: false,
            bomb_suspected: false,
            limits_hit: Vec::new(),
            findings: Vec::new(),
            nested: Vec::new(),
        }
    }

    fn push_finding(&mut self, kind: &str, name: &str) {
        if self.findings.len() < MAX_FINDINGS {
            self.findings.push(EntryFinding {
                kind: kind.to_string(),
                name: crate::util::truncate_chars(name, 200),
            });
        }
    }
}

/// Analyzes a ZIP-based container given as bytes. Never writes to disk.
pub fn analyze_zip(bytes: &[u8], limits: &ArchiveLimits) -> ArchiveReport {
    analyze_inner(bytes, limits, 0, None)
}

fn analyze_inner(
    bytes: &[u8],
    limits: &ArchiveLimits,
    depth: u32,
    entry_name: Option<String>,
) -> ArchiveReport {
    let mut report = ArchiveReport::empty(depth, entry_name);
    let mut archive = match ZipArchive::new(Cursor::new(bytes)) {
        Ok(archive) => archive,
        Err(_) => {
            report.readable = false;
            return report;
        }
    };
    report.duplicate_names = archive.has_duplicate_names();
    let total_entries = archive.len();
    report.entries_total = total_entries as u64;
    if total_entries > limits.max_entries {
        report.limits_hit.push(format!(
            "el archivo tiene {total_entries} entradas; solo se inspeccionan las primeras {}",
            limits.max_entries
        ));
    }
    let inspect_count = total_entries.min(limits.max_entries);

    // Pass 1: metadata only.
    let mut metas: Vec<EntryMeta> = Vec::with_capacity(inspect_count);
    let mut names: Vec<String> = Vec::with_capacity(inspect_count);
    for index in 0..inspect_count {
        if deadline_passed(limits.deadline) {
            report
                .limits_hit
                .push("tiempo de análisis agotado".to_string());
            break;
        }
        let Ok(entry) = archive.by_index_raw(index) else {
            report.unsupported_count += 1;
            continue;
        };
        let name = String::from_utf8_lossy(entry.name_raw()).into_owned();
        let meta = EntryMeta {
            index,
            is_dir: entry.is_dir(),
            encrypted: entry.encrypted(),
            symlink: entry.is_symlink()
                || entry
                    .unix_mode()
                    .is_some_and(|mode| mode & 0o170000 == 0o120000),
            compressed: entry.compressed_size(),
            declared: entry.size(),
            traversal: is_traversal(&name),
            name: name.clone(),
        };
        report.declared_uncompressed_bytes = report
            .declared_uncompressed_bytes
            .saturating_add(meta.declared);
        names.push(name);
        metas.push(meta);
    }
    report.flavor = detect_flavor(&names);
    report.entries_inspected = metas.len() as u64;

    // Metadata-based findings.
    for meta in &metas {
        if meta.encrypted {
            report.encrypted_count += 1;
            report.push_finding("encrypted", &meta.name);
        }
        if meta.traversal {
            report.traversal_count += 1;
            report.push_finding("traversal", &meta.name);
        }
        if meta.symlink {
            report.symlink_count += 1;
            report.push_finding("symlink", &meta.name);
        }
        if is_macro_name(&meta.name) {
            report.macro_count += 1;
            report.push_finding("macro", &meta.name);
        }
    }

    // Declared total above budget: refuse to decompress anything.
    if report.declared_uncompressed_bytes > limits.max_total_uncompressed {
        report.bomb_suspected = true;
        report.limits_hit.push(format!(
            "el tamaño descomprimido declarado ({} bytes) supera el límite de {} bytes; no se descomprime",
            report.declared_uncompressed_bytes, limits.max_total_uncompressed
        ));
        return report;
    }

    // Pass 2: measured decompression into a counting sink, under a shared budget.
    let archive_depth_ok = depth < limits.max_depth;
    for meta in &metas {
        if meta.is_dir || meta.encrypted || meta.symlink {
            continue;
        }
        if deadline_passed(limits.deadline) {
            report
                .limits_hit
                .push("tiempo de análisis agotado".to_string());
            break;
        }
        let budget = limits
            .max_total_uncompressed
            .saturating_sub(report.total_uncompressed_bytes);
        if budget == 0 {
            report.bomb_suspected = true;
            report
                .limits_hit
                .push("límite de tamaño descomprimido alcanzado".to_string());
            break;
        }
        let keep_full = archive_depth_ok
            && is_archive_name(&meta.name)
            && meta.declared <= limits.max_nested_bytes;
        let mut entry = match archive.by_index(meta.index) {
            Ok(entry) => entry,
            Err(_) => {
                report.unsupported_count += 1;
                report.push_finding("unsupported", &meta.name);
                continue;
            }
        };
        let mut capture = Capture::new(if keep_full {
            limits.max_nested_bytes
        } else {
            0
        });
        let copy_result = io::copy(
            &mut (&mut entry).take(budget.saturating_add(1)),
            &mut capture,
        );
        let read = capture.count;
        if copy_result.is_err() {
            // CRC mismatch, corrupted stream, or unsupported method: report and continue.
            report.total_uncompressed_bytes = report
                .total_uncompressed_bytes
                .saturating_add(read.min(budget));
            report.unsupported_count += 1;
            report.push_finding("unsupported", &meta.name);
            continue;
        }
        if read > budget {
            report.total_uncompressed_bytes =
                report.total_uncompressed_bytes.saturating_add(budget);
            report.bomb_suspected = true;
            report
                .limits_hit
                .push("el contenido descomprimido supera el presupuesto restante".to_string());
            break;
        }
        report.total_uncompressed_bytes += read;

        if meta.compressed > 0 {
            let ratio = read as f64 / meta.compressed as f64;
            report.max_observed_ratio =
                Some(report.max_observed_ratio.map_or(ratio, |r| r.max(ratio)));
            if ratio > limits.max_ratio && read > RATIO_MIN_BYTES {
                report.high_ratio_count += 1;
                report.bomb_suspected = true;
                report.push_finding("high_ratio", &meta.name);
            }
        } else if read > RATIO_MIN_BYTES {
            report.high_ratio_count += 1;
            report.bomb_suspected = true;
            report.push_finding("high_ratio", &meta.name);
        }

        if is_executable_name(&meta.name) || has_executable_magic(&capture.head) {
            report.executable_count += 1;
            report.push_finding("executable", &meta.name);
        }

        if let Some(full) = capture.full.take() {
            if full.starts_with(b"PK\x03\x04") && archive_depth_ok {
                let remaining_after = budget - read;
                let child_limits = ArchiveLimits {
                    max_total_uncompressed: remaining_after,
                    ..*limits
                };
                let nested =
                    analyze_inner(&full, &child_limits, depth + 1, Some(meta.name.clone()));
                report.total_uncompressed_bytes = report
                    .total_uncompressed_bytes
                    .saturating_add(nested.total_uncompressed_bytes);
                if nested.bomb_suspected {
                    report.bomb_suspected = true;
                }
                report.nested.push(nested);
            }
        } else if keep_full {
            report.limits_hit.push(format!(
                "entrada anidada '{}' demasiado grande para inspección recursiva",
                crate::util::truncate_chars(&meta.name, 120)
            ));
        }
    }

    if report.duplicate_names {
        report.push_finding("duplicate", "nombres de entrada repetidos");
    }
    report
}

#[derive(Debug)]
struct EntryMeta {
    index: usize,
    name: String,
    is_dir: bool,
    encrypted: bool,
    symlink: bool,
    compressed: u64,
    declared: u64,
    traversal: bool,
}

/// Counting writer: keeps the first bytes (for magic checks) and optionally the whole content
/// (for nested archives, up to a cap). Never touches the filesystem.
struct Capture {
    count: u64,
    head: Vec<u8>,
    full: Option<Vec<u8>>,
    full_cap: u64,
}

impl Capture {
    fn new(full_cap: u64) -> Self {
        Self {
            count: 0,
            head: Vec::with_capacity(4096),
            full: if full_cap > 0 { Some(Vec::new()) } else { None },
            full_cap,
        }
    }
}

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.count += buf.len() as u64;
        if self.head.len() < 4096 {
            let take = (4096 - self.head.len()).min(buf.len());
            self.head
                .extend_from_slice(buf.get(..take).unwrap_or_default());
        }
        if let Some(full) = self.full.as_mut() {
            if self.count <= self.full_cap {
                full.extend_from_slice(buf);
            } else {
                self.full = None;
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn is_traversal(name: &str) -> bool {
    let bytes = name.as_bytes();
    let drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    name.starts_with('/')
        || name.starts_with('\\')
        || drive
        || name.split(['/', '\\']).any(|part| part == "..")
}

fn is_macro_name(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with("vbaproject.bin")
}

fn is_archive_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        ".zip", ".jar", ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".apk", ".vsix",
        ".odt", ".ods", ".odp",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn is_executable_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        ".exe", ".dll", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
        ".wsf", ".hta", ".lnk", ".msi", ".sh", ".elf", ".so", ".dylib", ".jar",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn has_executable_magic(head: &[u8]) -> bool {
    head.starts_with(b"MZ")
        || head.starts_with(b"\x7FELF")
        || head.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
}

fn detect_flavor(names: &[String]) -> ArchiveFlavor {
    let has = |wanted: &str| names.iter().any(|name| name.eq_ignore_ascii_case(wanted));
    let office_prefix = names.iter().any(|name| {
        name.starts_with("word/") || name.starts_with("xl/") || name.starts_with("ppt/")
    });
    if has("[Content_Types].xml") && office_prefix {
        ArchiveFlavor::Ooxml
    } else if has("META-INF/MANIFEST.MF") {
        ArchiveFlavor::Jar
    } else if has("AndroidManifest.xml") {
        ArchiveFlavor::Apk
    } else {
        ArchiveFlavor::Plain
    }
}

/// Indicators for an archive report, including nested reports. Local, heuristic only.
pub fn indicators(report: &ArchiveReport) -> Vec<Indicator> {
    let mut out = Vec::new();
    collect_indicators(report, &mut out);
    out
}

fn collect_indicators(report: &ArchiveReport, out: &mut Vec<Indicator>) {
    let suffix = if report.depth == 0 {
        String::new()
    } else {
        format!("_nested{}", report.depth)
    };
    let where_text = match &report.entry_name {
        Some(name) => format!(" (dentro de '{}')", crate::util::truncate_chars(name, 80)),
        None => String::new(),
    };
    if !report.readable {
        out.push(heuristic(
            &format!("zip_unreadable{suffix}"),
            "Contenedor ZIP no válido",
            format!("El directorio central no se pudo leer{where_text}; el archivo puede estar dañado o manipulado."),
            RiskLevel::Medium,
            Vec::new(),
        ));
    }
    if report.traversal_count > 0 {
        out.push(heuristic(
            &format!("zip_traversal{suffix}"),
            "Rutas de entrada con path traversal",
            format!("Hay {} entradas con rutas absolutas o '..'{where_text}. Un extractor ingenuo escribiría fuera del directorio.", report.traversal_count),
            RiskLevel::High,
            entry_evidence(report, "traversal"),
        ));
    }
    if report.bomb_suspected {
        out.push(heuristic(
            &format!("zip_bomb_suspected{suffix}"),
            "Posible bomba de descompresión",
            format!("El tamaño o la relación de compresión superan los límites de seguridad{where_text}. No se ha descomprimido el resto."),
            RiskLevel::High,
            entry_evidence(report, "high_ratio"),
        ));
    }
    if report.macro_count > 0 {
        out.push(heuristic(
            &format!("ooxml_macros{suffix}"),
            "Macros VBA presentes",
            format!("El contenedor incluye vbaProject.bin{where_text}. Las macros pueden ejecutar código al abrir el documento."),
            RiskLevel::High,
            entry_evidence(report, "macro"),
        ));
    }
    if report.executable_count > 0 {
        out.push(heuristic(
            &format!("zip_embedded_executable{suffix}"),
            "Ejecutables dentro del contenedor",
            format!(
                "Hay {} entradas con extensión o cabecera ejecutable{where_text}.",
                report.executable_count
            ),
            RiskLevel::Medium,
            entry_evidence(report, "executable"),
        ));
    }
    if report.encrypted_count > 0 {
        out.push(heuristic(
            &format!("zip_encrypted_entries{suffix}"),
            "Entradas cifradas",
            format!(
                "Hay {} entradas cifradas{where_text}. Su contenido no puede inspeccionarse.",
                report.encrypted_count
            ),
            RiskLevel::Medium,
            entry_evidence(report, "encrypted"),
        ));
    }
    if report.symlink_count > 0 {
        out.push(heuristic(
            &format!("zip_symlinks{suffix}"),
            "Enlaces simbólicos en el contenedor",
            format!("Hay {} entradas que son enlaces simbólicos{where_text}. Pueden apuntar fuera del directorio de extracción.", report.symlink_count),
            RiskLevel::Medium,
            entry_evidence(report, "symlink"),
        ));
    }
    if report.duplicate_names {
        out.push(heuristic(
            &format!("zip_duplicate_names{suffix}"),
            "Nombres de entrada duplicados",
            format!("El directorio contiene nombres repetidos{where_text}; distintos extractores pueden devolver contenidos diferentes."),
            RiskLevel::Medium,
            Vec::new(),
        ));
    }
    if report.unsupported_count > 0 {
        out.push(heuristic(
            &format!("zip_unsupported_entries{suffix}"),
            "Entradas no legibles o con método no soportado",
            format!(
                "Hay {} entradas que no se han podido leer{where_text}.",
                report.unsupported_count
            ),
            RiskLevel::Low,
            entry_evidence(report, "unsupported"),
        ));
    }
    for limit in &report.limits_hit {
        out.push(heuristic(
            &format!("zip_limit{suffix}"),
            "Límite de inspección alcanzado",
            format!("{limit}{where_text}."),
            RiskLevel::Low,
            Vec::new(),
        ));
    }
    for nested in &report.nested {
        collect_indicators(nested, out);
    }
}

fn entry_evidence(report: &ArchiveReport, kind: &str) -> Vec<katia_core::result::Evidence> {
    report
        .findings
        .iter()
        .filter(|finding| finding.kind == kind)
        .take(10)
        .map(|finding| evidence("Entrada", finding.name.clone(), "local:archive"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use zip::CompressionMethod;
    use zip::write::{SimpleFileOptions, ZipWriter};

    fn build_zip(entries: &[(&str, &[u8])], method: CompressionMethod) -> Vec<u8> {
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default().compression_method(method);
        for (name, data) in entries {
            writer.start_file(*name, options).expect("start");
            writer.write_all(data).expect("write");
        }
        writer.finish().expect("finish").into_inner()
    }

    #[test]
    fn benign_archive_has_no_indicators() {
        let bytes = build_zip(&[("readme.txt", b"hello")], CompressionMethod::Stored);
        let report = analyze_zip(&bytes, &ArchiveLimits::default());
        assert!(report.readable);
        assert_eq!(report.entries_total, 1);
        assert_eq!(report.total_uncompressed_bytes, 5);
        assert!(indicators(&report).is_empty());
    }

    #[test]
    fn detects_traversal_and_embedded_executable_without_extracting() {
        let bytes = build_zip(
            &[("../../evil.txt", b"x"), ("tool.exe", b"MZ\x90\x00payload")],
            CompressionMethod::Stored,
        );
        let report = analyze_zip(&bytes, &ArchiveLimits::default());
        assert_eq!(report.traversal_count, 1);
        assert!(report.executable_count >= 1);
        let ids: Vec<String> = indicators(&report).into_iter().map(|i| i.id).collect();
        assert!(ids.contains(&"zip_traversal".to_string()));
        assert!(ids.contains(&"zip_embedded_executable".to_string()));
    }

    #[test]
    fn office_macros_are_detected_in_ooxml() {
        let bytes = build_zip(
            &[
                ("[Content_Types].xml", b"<Types/>"),
                ("word/document.xml", b"<w/>"),
                ("word/vbaProject.bin", b"macro"),
            ],
            CompressionMethod::Stored,
        );
        let report = analyze_zip(&bytes, &ArchiveLimits::default());
        assert_eq!(report.flavor, ArchiveFlavor::Ooxml);
        assert_eq!(report.macro_count, 1);
        assert!(indicators(&report).iter().any(|i| i.id == "ooxml_macros"));
    }

    #[test]
    fn decompression_budget_stops_bombs_and_measures_real_size() {
        // 4 MiB of zeros deflates to a few KiB: a classic high-ratio entry.
        let zeros = vec![0u8; 4 * 1024 * 1024];
        let bytes = build_zip(&[("zeros.bin", &zeros)], CompressionMethod::Deflated);
        let limits = ArchiveLimits {
            max_total_uncompressed: 1024 * 1024,
            ..ArchiveLimits::default()
        };
        let report = analyze_zip(&bytes, &limits);
        assert!(
            report.bomb_suspected,
            "declared size above budget must be flagged"
        );
        assert_eq!(
            report.total_uncompressed_bytes, 0,
            "nothing decompressed when declared size exceeds budget"
        );

        let ratio_limits = ArchiveLimits {
            max_ratio: 10.0,
            ..ArchiveLimits::default()
        };
        let report = analyze_zip(&bytes, &ratio_limits);
        assert!(report.high_ratio_count >= 1);
        assert_eq!(report.total_uncompressed_bytes, zeros.len() as u64);
    }

    #[test]
    fn nested_archives_are_bounded_by_depth() {
        let inner = build_zip(&[("a.txt", b"inner")], CompressionMethod::Stored);
        let middle = build_zip(&[("inner.zip", &inner)], CompressionMethod::Stored);
        let outer = build_zip(&[("middle.zip", &middle)], CompressionMethod::Stored);
        let report = analyze_zip(&outer, &ArchiveLimits::default());
        assert_eq!(report.nested.len(), 1);
        assert_eq!(report.nested[0].nested.len(), 1);
        let shallow = ArchiveLimits {
            max_depth: 1,
            ..ArchiveLimits::default()
        };
        let report = analyze_zip(&outer, &shallow);
        assert!(report.nested.is_empty() || report.nested[0].nested.is_empty());
    }

    #[test]
    fn malformed_input_is_unreadable_not_panic() {
        let report = analyze_zip(b"PK\x03\x04 not really a zip", &ArchiveLimits::default());
        assert!(!report.readable);
        assert!(!indicators(&report).is_empty());
        assert!(analyze_zip(&[], &ArchiveLimits::default()).entries_total == 0);
    }
}
