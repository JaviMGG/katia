//! Report types and the final assembly into a shared [`AnalysisResult`].
//!
//! Verdict rules (never collapsed, never "safe"):
//! - `MaliciousConfirmed`: at least one `Confirmed` indicator (hash reputation or engine signature).
//! - `SuspiciousHeuristic`: no confirmed indicator, but at least one heuristic indicator of Medium or higher.
//! - `Unknown`: no confirmed or medium signal, and a structural analyzer failed or was skipped.
//! - `NoKnownDetections`: nothing flagged by the sources or the heuristics. This is NOT a safety verdict.
//!
//! `NotAnalyzed` is used for individual sources and engines that did not run.

use chrono::Utc;
use katia_core::result::{
    AnalysisResult, Confidence, Evidence, Indicator, RiskLevel, SourceStatus, Verdict,
};
use serde::{Deserialize, Serialize};

use crate::archive::ArchiveReport;
use crate::binary::{ElfInfo, MachOInfo, PeInfo};
use crate::document::{OleReport, PdfReport};
use crate::engines::EngineResult;
use crate::format::{FileFormat, FormatCheck};
use crate::hash::FileHashes;
use crate::metadata::FileMetadata;
use crate::reputation::ReputationCheck;
use crate::script::ScriptReport;
use crate::strings::StringsReport;

/// Tool identifier. Must match the descriptor registered for this tool.
pub const TOOL_NAME: &str = "file_inspect";

/// Structural analysis of the binary, if any.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StructureInfo {
    /// The format has no structural analyzer in this module.
    NotApplicable,
    Pe(PeInfo),
    Elf(ElfInfo),
    MachO(MachOInfo),
    /// The analyzer ran and failed. `reason` is generic and contains no file content.
    Failed {
        format: FileFormat,
        reason: String,
    },
    /// The analyzer did not run (for example, the file exceeds the parse limit).
    Skipped {
        reason: String,
    },
}

/// Local analysis of one file. Contains no file path and no file content.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileReport {
    pub file_name: String,
    pub size_bytes: u64,
    /// True when the whole file was read into memory for structural and content analysis.
    pub fully_analyzed: bool,
    pub metadata: FileMetadata,
    pub hashes: FileHashes,
    pub format: FormatCheck,
    pub entropy: Option<f64>,
    pub structure: StructureInfo,
    pub archive: Option<ArchiveReport>,
    pub pdf: Option<PdfReport>,
    pub ole: Option<OleReport>,
    pub script: Option<ScriptReport>,
    pub strings: Option<StringsReport>,
    pub indicators: Vec<Indicator>,
    /// True when an analyzer that applies to the format could not run or failed.
    pub analysis_incomplete: bool,
    pub limitations: Vec<String>,
}

/// Full output of `file_inspect`: the shared result plus the detailed file report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileInspection {
    pub result: AnalysisResult,
    pub report: FileReport,
    pub reputation: ReputationCheck,
    pub engines: Vec<EngineResult>,
}

impl FileInspection {
    /// Combines local analysis, reputation and engine results into the shared result.
    pub fn assemble(
        report: FileReport,
        reputation: ReputationCheck,
        engines: Vec<EngineResult>,
    ) -> Self {
        let mut indicators: Vec<Indicator> = report.indicators.clone();
        let sha256 = report.hashes.sha256.clone();
        if let Some(indicator) = reputation.indicator(&sha256) {
            indicators.push(indicator);
        }
        for engine in &engines {
            if let Some(indicator) = engine.indicator(&sha256) {
                indicators.push(indicator);
            }
        }

        let has_confirmed = indicators
            .iter()
            .any(|i| i.confidence == Confidence::Confirmed);
        let max_heuristic = indicators
            .iter()
            .filter(|i| i.confidence == Confidence::Heuristic)
            .map(|i| i.severity)
            .max_by_key(|severity| risk_rank(*severity));
        let suspicious = max_heuristic
            .is_some_and(|severity| risk_rank(severity) >= risk_rank(RiskLevel::Medium));

        let verdict = if has_confirmed {
            Verdict::MaliciousConfirmed
        } else if suspicious {
            Verdict::SuspiciousHeuristic
        } else if report.analysis_incomplete {
            Verdict::Unknown
        } else {
            Verdict::NoKnownDetections
        };

        let risk = match verdict {
            Verdict::MaliciousConfirmed => RiskLevel::Critical,
            Verdict::SuspiciousHeuristic => max_heuristic.unwrap_or(RiskLevel::Medium),
            Verdict::Unknown | Verdict::NotAnalyzed => RiskLevel::Unknown,
            Verdict::NoKnownDetections => RiskLevel::Low,
        };

        let mut result =
            AnalysisResult::new(TOOL_NAME, summary_text(&report, verdict, indicators.len()));
        result.verdict = verdict;
        result.risk = risk;
        result.analyzed_at = Utc::now();
        result.evidence = base_evidence(&report);
        result.sources = std::iter::once(reputation.source_status())
            .chain(engines.iter().map(EngineResult::source_status))
            .collect::<Vec<SourceStatus>>();
        result.limitations = limitations(&report, &reputation, &engines);
        result.recommendations = recommendations(verdict);
        result.indicators = indicators;
        Self {
            result,
            report,
            reputation,
            engines,
        }
    }
}

fn risk_rank(risk: RiskLevel) -> u8 {
    match risk {
        RiskLevel::Unknown => 0,
        RiskLevel::Low => 1,
        RiskLevel::Medium => 2,
        RiskLevel::High => 3,
        RiskLevel::Critical => 4,
    }
}

fn summary_text(report: &FileReport, verdict: Verdict, indicator_count: usize) -> String {
    let format_text = format!("Formato detectado: {}.", report.format.detected.label());
    let body = match verdict {
        Verdict::MaliciousConfirmed => {
            "Una fuente o motor verificable ha confirmado una detección sobre este archivo.".to_string()
        }
        Verdict::SuspiciousHeuristic => format!(
            "Se han encontrado {indicator_count} indicadores, incluidas señales heurísticas de riesgo medio o superior. No están confirmados."
        ),
        Verdict::Unknown => {
            "No se puede determinar el resultado: un analizador aplicable no ha podido completar el análisis.".to_string()
        }
        Verdict::NoKnownDetections => {
            "Ninguna fuente ni heurística ha marcado el archivo. Esto no significa que sea seguro.".to_string()
        }
        Verdict::NotAnalyzed => "El análisis no se ha ejecutado.".to_string(),
    };
    format!("{format_text} {body}")
}

fn base_evidence(report: &FileReport) -> Vec<Evidence> {
    let mut out = vec![
        ev("SHA-256", &report.hashes.sha256, "local:hash"),
        ev("SHA-1", &report.hashes.sha1, "local:hash"),
        ev("MD5", &report.hashes.md5, "local:hash"),
        ev(
            "Tamaño (bytes)",
            &report.size_bytes.to_string(),
            "local:metadata",
        ),
        ev(
            "Formato detectado",
            report.format.detected.label(),
            "local:format",
        ),
    ];
    if let Some(extension) = &report.format.declared_extension {
        out.push(ev(
            "Extensión declarada",
            &format!(".{extension}"),
            "local:format",
        ));
    }
    if let Some(entropy) = report.entropy {
        out.push(ev(
            "Entropía global (bits/byte)",
            &format!("{entropy:.3}"),
            "local:entropy",
        ));
    }
    if let Some(mode) = &report.metadata.unix_mode {
        out.push(ev("Permisos (octal)", mode, "local:metadata"));
    }
    out
}

fn ev(label: &str, value: &str, source: &str) -> Evidence {
    Evidence {
        label: label.to_string(),
        value: value.to_string(),
        source: source.to_string(),
    }
}

fn limitations(
    report: &FileReport,
    reputation: &ReputationCheck,
    engines: &[EngineResult],
) -> Vec<String> {
    let mut out = report.limitations.clone();
    out.push("Análisis estático: el archivo no se ejecuta; el comportamiento en ejecución no se observa.".into());
    out.push("Las señales heurísticas no son detecciones confirmadas.".into());
    if !matches!(
        reputation.verdict,
        Verdict::MaliciousConfirmed | Verdict::NoKnownDetections
    ) {
        out.push(format!("Reputación de hash: {}", reputation.detail));
    } else if reputation.verdict == Verdict::NoKnownDetections {
        out.push("La reputación del hash solo cubre lo que conoce la fuente consultada.".into());
    }
    for engine in engines {
        if matches!(engine.verdict, Verdict::NotAnalyzed | Verdict::Unknown) {
            out.push(format!("{}: {}", engine.engine, engine.detail));
        }
    }
    out
}

fn recommendations(verdict: Verdict) -> Vec<String> {
    let mut out =
        vec!["No ejecute ni abra el archivo si no procede de una fuente de confianza.".to_string()];
    match verdict {
        Verdict::MaliciousConfirmed => {
            out.push("Aísle el archivo y avise a su equipo de seguridad. No lo distribuya.".into());
        }
        Verdict::SuspiciousHeuristic => {
            out.push(
                "Verifique el origen del archivo por un canal independiente antes de usarlo."
                    .into(),
            );
        }
        Verdict::Unknown => {
            out.push(
                "Revise el archivo con un motor antivirus de confianza antes de usarlo.".into(),
            );
        }
        Verdict::NoKnownDetections | Verdict::NotAnalyzed => {
            out.push(
                "La ausencia de detecciones no equivale a seguridad: trate el archivo con cautela."
                    .into(),
            );
        }
    }
    out.push(
        "Conserve el archivo original sin modificar si necesita un análisis posterior.".into(),
    );
    out
}
