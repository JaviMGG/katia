//! Inspection pipeline. Local work is CPU-bound and runs on a blocking thread; network is never used
//! (reputation goes through the [`HashReputation`] trait, which the caller provides).
//!
//! Pipeline:
//! 1. Metadata and hashes (SHA-256, SHA-1, MD5). Files up to `max_parse_bytes` are read once and the
//!    hashes match the bytes analyzed; larger files are hashed by streaming and only the header is read.
//! 2. Format identification by magic bytes and comparison with the declared extension.
//! 3. File name anomalies (double executable extension, bidi control characters).
//! 4. Structure and content analyzers chosen by format: PE/ELF/Mach-O headers, ZIP containers (no
//!    extraction), PDF and OLE markers, script heuristics. Each analyzer runs behind `catch_unwind`.
//! 5. Strings (ASCII and UTF-16LE) and whole-file entropy.
//! 6. Reputation lookup (trait) and optional engines (ClamAV if installed; YARA is only probed).
//! 7. Assembly into [`FileInspection`].

use std::fs::File;
use std::io::Read;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::time::{Duration, Instant};

use katia_core::jobs::with_timeout;
use katia_core::result::{Indicator, RiskLevel, Verdict};
use katia_core::safe_fs::{ValidatedFile, read_bounded};
use katia_core::{KatiaError, KatiaResult};

use crate::archive::{ArchiveLimits, analyze_zip, indicators as archive_indicators};
use crate::binary::{ParseError, PeInfo, SectionInfo, parse_elf, parse_macho, parse_pe};
use crate::document::{analyze_ole, analyze_pdf, ole_indicators, pdf_indicators};
use crate::engines::{EngineResult, EngineState, scan_with_clamav, yara_status};
use crate::format::{FileFormat, check_format, detect_format, mismatch_indicator, name_anomalies};
use crate::hash::{hash_bytes, hash_file_streaming};
use crate::metadata::read_metadata;
use crate::report::{FileInspection, FileReport, StructureInfo};
use crate::reputation::{HashReputation, check_reputation};
use crate::script::{analyze_script, script_indicators};
use crate::strings::{StringOptions, extract_strings};
use crate::util::{deadline_passed, evidence, heuristic, shannon_entropy};

/// Bytes read from the start of a file for format detection.
const HEAD_BYTES: usize = 64 * 1024;
/// Sections with entropy at or above this value and enough raw data are reported (packing or encryption).
const HIGH_ENTROPY: f64 = 7.2;
const MIN_ENTROPY_SECTION_BYTES: u64 = 4096;

/// Limits and budgets for one inspection.
#[derive(Debug, Clone, Copy)]
pub struct InspectOptions {
    /// Files up to this size are read fully for structure and content analysis.
    pub max_parse_bytes: u64,
    /// Time budget for the local pipeline.
    pub time_budget: Duration,
    /// Maximum bytes scanned for strings.
    pub max_strings_scan: usize,
    /// Timeout for the ClamAV run, when installed.
    pub engine_timeout: Duration,
    pub archive: ArchiveLimits,
}

impl Default for InspectOptions {
    fn default() -> Self {
        Self {
            max_parse_bytes: 64 * 1024 * 1024,
            time_budget: Duration::from_secs(30),
            max_strings_scan: 16 * 1024 * 1024,
            engine_timeout: Duration::from_secs(120),
            archive: ArchiveLimits::default(),
        }
    }
}

/// Local, synchronous analysis of a validated file. CPU-bound: call from a blocking context.
pub fn inspect_local(file: &ValidatedFile, options: &InspectOptions) -> KatiaResult<FileReport> {
    let deadline = Instant::now() + options.time_budget;
    let file_name = file.display_name();
    let metadata = read_metadata(&file.path)?;
    let fully_analyzed = file.size_bytes <= options.max_parse_bytes;

    let mut limitations = Vec::new();
    let mut indicators: Vec<Indicator> = Vec::new();
    let mut analysis_incomplete = false;

    // 1. Hashes and content buffer.
    let (content, hashes, head) = if fully_analyzed {
        let bytes = read_bounded(file, options.max_parse_bytes)?;
        let hashes = hash_bytes(&bytes);
        let head = bytes[..bytes.len().min(HEAD_BYTES)].to_vec();
        (Some(bytes), hashes, head)
    } else {
        let hashes = hash_file_streaming(&file.path, file.size_bytes)?;
        let head = read_head(&file.path, HEAD_BYTES)?;
        limitations.push(format!(
            "Archivo mayor de {} MiB: solo se calculan hashes y cabecera; sin análisis de estructura ni de contenido.",
            options.max_parse_bytes / (1024 * 1024)
        ));
        (None, hashes, head)
    };

    // 2 and 3. Format and name.
    // With the whole file in memory, detection sees all of it (a PE header offset may lie past the head).
    let detected = match content.as_deref() {
        Some(bytes) => detect_format(bytes),
        None => detect_format(&head),
    };
    let format = check_format(&file_name, detected);
    indicators.extend(name_anomalies(&file_name));
    indicators.extend(mismatch_indicator(&format));
    let extension = format.declared_extension.clone();

    // 4. Structure and content.
    let mut structure = StructureInfo::NotApplicable;
    let mut archive = None;
    let mut pdf = None;
    let mut ole = None;
    let mut script = None;
    let mut strings = None;
    let mut entropy = None;

    match content.as_deref() {
        None => {
            structure = StructureInfo::Skipped {
                reason: "archivo mayor que el límite de análisis en memoria".into(),
            };
            analysis_incomplete = true;
        }
        Some(bytes) => {
            entropy = Some(shannon_entropy(bytes));
            let string_options = StringOptions {
                max_scan_bytes: options.max_strings_scan,
                deadline: Some(deadline),
                ..StringOptions::default()
            };
            strings = Some(extract_strings(bytes, &string_options));

            let mut archive_limits = options.archive;
            archive_limits.deadline = Some(deadline);
            match detected {
                FileFormat::Pe => match guarded(|| parse_pe(bytes)) {
                    Ok(Ok(info)) => {
                        indicators.extend(pe_indicators(&info));
                        indicators.extend(section_indicators(&info.sections));
                        structure = StructureInfo::Pe(info);
                    }
                    other => {
                        analysis_incomplete = true;
                        structure = failed(detected, other);
                    }
                },
                FileFormat::Elf => match guarded(|| parse_elf(bytes)) {
                    Ok(Ok(info)) => {
                        indicators.extend(section_indicators(&info.sections));
                        structure = StructureInfo::Elf(info);
                    }
                    other => {
                        analysis_incomplete = true;
                        structure = failed(detected, other);
                    }
                },
                FileFormat::MachO | FileFormat::MachOFat => match guarded(|| parse_macho(bytes)) {
                    Ok(Ok(info)) => {
                        indicators.extend(section_indicators(&info.sections));
                        structure = StructureInfo::MachO(info);
                    }
                    other => {
                        analysis_incomplete = true;
                        structure = failed(detected, other);
                    }
                },
                FileFormat::Zip => match guarded(|| analyze_zip(bytes, &archive_limits)) {
                    Ok(report) => {
                        if !report.readable {
                            analysis_incomplete = true;
                        }
                        indicators.extend(archive_indicators(&report));
                        archive = Some(report);
                    }
                    Err(reason) => {
                        analysis_incomplete = true;
                        limitations.push(reason);
                    }
                },
                FileFormat::Pdf => match guarded(|| analyze_pdf(bytes)) {
                    Ok(report) => {
                        indicators.extend(pdf_indicators(&report));
                        pdf = Some(report);
                    }
                    Err(reason) => {
                        analysis_incomplete = true;
                        limitations.push(reason);
                    }
                },
                FileFormat::OleCfb => match guarded(|| analyze_ole(bytes)) {
                    Ok(report) => {
                        if !report.readable {
                            analysis_incomplete = true;
                        }
                        indicators.extend(ole_indicators(&report));
                        ole = Some(report);
                    }
                    Err(reason) => {
                        analysis_incomplete = true;
                        limitations.push(reason);
                    }
                },
                FileFormat::Text => {
                    let ext = extension.as_deref();
                    match guarded(|| analyze_script(bytes, ext)) {
                        Ok(report) => {
                            indicators.extend(script_indicators(&report));
                            script = Some(report);
                        }
                        Err(reason) => {
                            analysis_incomplete = true;
                            limitations.push(reason);
                        }
                    }
                }
                _ => {}
            }
            if matches!(structure, StructureInfo::NotApplicable)
                && archive.is_none()
                && pdf.is_none()
                && ole.is_none()
                && script.is_none()
                && !matches!(detected, FileFormat::Empty)
            {
                limitations.push(format!(
                    "Sin analizador de contenido específico para el formato {}: solo se aplican hashes, cabecera, cadenas y entropía.",
                    detected.label()
                ));
            }
            if matches!(detected, FileFormat::Empty) {
                limitations.push("El archivo está vacío.".into());
            }
            if deadline_passed(Some(deadline)) {
                limitations.push("Se alcanzó el tiempo de análisis: algunos resultados pueden estar incompletos.".into());
            }
        }
    }

    if detected == FileFormat::DosMz && format.expected.contains(&FileFormat::Pe) {
        analysis_incomplete = true;
        limitations.push(
            "La extensión espera un ejecutable PE, pero la cabecera PE no es válida o está truncada.".into(),
        );
    }
    if matches!(detected, FileFormat::Pe) {
        limitations.push(
            "Firma digital: solo se comprueba la presencia de la tabla de certificados. La validez no se verifica.".into(),
        );
    }
    if matches!(
        detected,
        FileFormat::Pe | FileFormat::Elf | FileFormat::MachO | FileFormat::MachOFat
    ) && matches!(structure, StructureInfo::NotApplicable)
    {
        analysis_incomplete = true;
    }

    Ok(FileReport {
        file_name,
        size_bytes: file.size_bytes,
        fully_analyzed,
        metadata,
        hashes,
        format,
        entropy,
        structure,
        archive,
        pdf,
        ole,
        script,
        strings,
        indicators,
        analysis_incomplete,
        limitations,
    })
}

/// Full inspection: local pipeline (blocking, time-bounded), reputation lookup, optional engines, assembly.
/// `offline` skips the reputation source. Local engines do not use the network, so they still run.
pub async fn inspect_file<R: HashReputation>(
    file: ValidatedFile,
    options: InspectOptions,
    reputation: &R,
    offline: bool,
) -> KatiaResult<FileInspection> {
    let scan_path = file.path.clone();
    let local_budget = options.time_budget + Duration::from_secs(5);
    let report = with_timeout(local_budget, async {
        tokio::task::spawn_blocking(move || inspect_local(&file, &options))
            .await
            .map_err(|_| {
                KatiaError::Internal("el análisis local ha terminado de forma inesperada".into())
            })?
    })
    .await?;

    let reputation_check = check_reputation(reputation, &report.hashes.sha256, offline).await;

    let engine_timeout = options.engine_timeout;
    let clamav = tokio::task::spawn_blocking(move || scan_with_clamav(&scan_path, engine_timeout))
        .await
        .unwrap_or_else(|_| EngineResult {
            engine: "clamav".into(),
            state: EngineState::Error,
            verdict: Verdict::Unknown,
            detail: "El análisis con ClamAV ha terminado de forma inesperada.".into(),
            signature: None,
        });
    let engines = vec![clamav, yara_status()];

    Ok(FileInspection::assemble(report, reputation_check, engines))
}

fn failed<T>(format: FileFormat, outcome: Result<Result<T, ParseError>, String>) -> StructureInfo {
    let reason = match outcome {
        Ok(Err(error)) => error.0,
        Err(reason) => reason,
        Ok(Ok(_)) => "sin error".to_string(),
    };
    StructureInfo::Failed { format, reason }
}

/// Runs `work`, converting a panic into a generic error string. Parsers must never take the app down.
fn guarded<T>(work: impl FnOnce() -> T) -> Result<T, String> {
    catch_unwind(AssertUnwindSafe(work))
        .map_err(|_| "el analizador ha fallado de forma controlada con este archivo".to_string())
}

fn read_head(path: &Path, max: usize) -> KatiaResult<Vec<u8>> {
    let file = File::open(path).map_err(|_| KatiaError::InvalidPath)?;
    let mut buffer = Vec::with_capacity(max);
    file.take(max as u64).read_to_end(&mut buffer)?;
    Ok(buffer)
}

/// Import names associated with process injection or remote code execution. Heuristic only: many
/// legitimate programs import some of them.
const INJECTION_APIS: &[&str] = &[
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "NtUnmapViewOfSection",
    "NtWriteVirtualMemory",
    "QueueUserAPC",
    "SetWindowsHookExA",
    "SetWindowsHookExW",
    "URLDownloadToFileA",
    "URLDownloadToFileW",
    "WinExec",
];

/// Known packer section names (heuristic).
const PACKER_SECTIONS: &[&str] = &[
    "UPX0", "UPX1", "UPX2", ".vmp0", ".vmp1", ".themida", ".aspack", ".MPRESS1", ".MPRESS2",
];

fn pe_indicators(info: &PeInfo) -> Vec<Indicator> {
    let mut out = Vec::new();
    let mut hits: Vec<String> = Vec::new();
    for library in &info.imports {
        for function in &library.functions {
            if INJECTION_APIS.iter().any(|api| api == function) {
                hits.push(format!("{}!{}", library.library, function));
            }
        }
    }
    if hits.len() >= 2 {
        out.push(heuristic(
            "pe_injection_apis",
            "Combinación de APIs de inyección de código",
            format!("Se importan {} APIs asociadas a inyección o ejecución remota. Señal heurística: muchos programas legítimos las usan también.", hits.len()),
            RiskLevel::Medium,
            hits.iter().take(10).map(|h| evidence("Import", h.clone(), "local:pe")).collect(),
        ));
    }
    let packers: Vec<String> = info
        .sections
        .iter()
        .filter(|s| {
            PACKER_SECTIONS
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&s.name))
        })
        .map(|s| s.name.clone())
        .collect();
    if !packers.is_empty() {
        out.push(heuristic(
            "pe_packer_section",
            "Sección típica de empaquetador",
            "Los nombres de sección corresponden a un empaquetador conocido. El contenido original puede estar comprimido u ofuscado.",
            RiskLevel::Medium,
            packers.iter().map(|name| evidence("Sección", name.clone(), "local:pe")).collect(),
        ));
    }
    out
}

fn section_indicators(sections: &[SectionInfo]) -> Vec<Indicator> {
    let mut out = Vec::new();
    let high: Vec<&SectionInfo> = sections
        .iter()
        .filter(|s| s.entropy >= HIGH_ENTROPY && s.raw_size >= MIN_ENTROPY_SECTION_BYTES)
        .collect();
    if !high.is_empty() {
        out.push(heuristic(
            "high_entropy_section",
            "Sección de alta entropía",
            "Una o más secciones tienen entropía cercana a 8 bits por byte, habitual en contenido cifrado o comprimido.",
            RiskLevel::Medium,
            high.iter()
                .take(10)
                .map(|s| evidence("Sección", format!("{} (entropía {:.3})", s.name, s.entropy), "local:entropy"))
                .collect(),
        ));
    }
    let wx: Vec<&SectionInfo> = sections
        .iter()
        .filter(|s| s.executable && s.writable)
        .collect();
    if !wx.is_empty() {
        out.push(heuristic(
            "writable_executable_section",
            "Sección escribible y ejecutable",
            "Una sección es a la vez escribible y ejecutable. Algunos cargadores de código lo hacen para desempaquetar.",
            RiskLevel::Medium,
            wx.iter().take(10).map(|s| evidence("Sección", s.name.clone(), "local:structure")).collect(),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use katia_core::safe_fs::validate_regular_file;

    fn validated(dir: &Path, name: &str, data: &[u8]) -> ValidatedFile {
        let path = dir.join(name);
        std::fs::write(&path, data).expect("write");
        validate_regular_file(&path, 10 * 1024 * 1024).expect("validate")
    }

    #[test]
    fn executable_renamed_to_pdf_is_suspicious_and_not_safe() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut data = vec![0u8; 0x200];
        data[0..2].copy_from_slice(b"MZ");
        data[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        data[0x80..0x84].copy_from_slice(b"PE\0\0");
        let file = validated(dir.path(), "invoice.pdf", &data);
        let report = inspect_local(&file, &InspectOptions::default()).expect("inspect");
        assert_eq!(report.format.detected, FileFormat::Pe);
        assert!(report.format.mismatch);
        let inspection = FileInspection::assemble(
            report,
            crate::reputation::ReputationCheck {
                source: "none".into(),
                state: katia_core::result::SourceState::NotConfigured,
                verdict: katia_core::result::Verdict::NotAnalyzed,
                detail: String::new(),
                outcome: None,
            },
            Vec::new(),
        );
        assert_eq!(
            inspection.result.verdict,
            katia_core::result::Verdict::SuspiciousHeuristic
        );
        assert!(
            inspection
                .result
                .indicators
                .iter()
                .all(|i| i.confidence != katia_core::result::Confidence::Confirmed)
        );
    }

    #[test]
    fn plain_text_is_no_known_detections_with_limitations() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = validated(
            dir.path(),
            "notes.txt",
            b"just some notes\nnothing special here\n",
        );
        let report = inspect_local(&file, &InspectOptions::default()).expect("inspect");
        assert!(report.fully_analyzed);
        assert_eq!(report.hashes.sha256.len(), 64);
        let inspection = FileInspection::assemble(
            report,
            crate::reputation::ReputationCheck {
                source: "none".into(),
                state: katia_core::result::SourceState::NotConfigured,
                verdict: katia_core::result::Verdict::NotAnalyzed,
                detail: "sin fuente".into(),
                outcome: None,
            },
            Vec::new(),
        );
        assert_eq!(
            inspection.result.verdict,
            katia_core::result::Verdict::NoKnownDetections
        );
        assert!(
            inspection
                .result
                .summary
                .contains("no significa que sea seguro")
        );
    }

    #[test]
    fn truncated_pe_is_incomplete_not_panic() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = validated(
            dir.path(),
            "broken.exe",
            b"MZ\x90\x00\x00\x00\x00\x00PE\x00\x00",
        );
        let report = inspect_local(&file, &InspectOptions::default()).expect("inspect");
        assert_eq!(report.format.detected, FileFormat::DosMz);
        assert!(report.analysis_incomplete);
        assert!(matches!(report.structure, StructureInfo::NotApplicable));
    }

    #[test]
    fn zip_with_traversal_is_flagged() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        use std::io::Write as _;
        writer.start_file("../escape.txt", options).expect("start");
        writer.write_all(b"x").expect("write");
        let bytes = writer.finish().expect("finish").into_inner();
        let file = validated(dir.path(), "bundle.zip", &bytes);
        let report = inspect_local(&file, &InspectOptions::default()).expect("inspect");
        assert!(report.indicators.iter().any(|i| i.id == "zip_traversal"));
    }
}
