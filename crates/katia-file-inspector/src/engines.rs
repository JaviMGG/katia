//! Optional external engines: YARA and ClamAV.
//!
//! Rules:
//! - Presence is checked on `PATH` before any use. A missing engine is `NotInstalled` and its verdict
//!   is `NotAnalyzed`. KATIA never depends on these engines.
//! - Only fixed binaries are run, with fixed arguments and no shell. The file path is the canonical
//!   path of a validated granted file. The file is only read by the scanner, never executed.
//! - A run is bounded by a timeout (the child is killed) and its stdout is capped.
//! - YARA needs a rules set. KATIA has no rules configuration yet, so a detected YARA is reported as
//!   `NotConfigured` and is not run.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use katia_core::result::{
    Confidence, Evidence, Indicator, RiskLevel, SourceState, SourceStatus, Verdict,
};
use serde::{Deserialize, Serialize};

/// Maximum stdout bytes kept from an engine.
const MAX_ENGINE_OUTPUT: u64 = 64 * 1024;

/// State of one engine run or detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineState {
    NotInstalled,
    NotConfigured,
    Clean,
    Infected,
    Error,
}

/// Result of one engine for the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineResult {
    pub engine: String,
    pub state: EngineState,
    pub verdict: Verdict,
    pub detail: String,
    /// Signature name reported by the engine (ClamAV), only when `state` is `Infected`.
    pub signature: Option<String>,
}

impl EngineResult {
    /// Source status line for the result.
    pub fn source_status(&self) -> SourceStatus {
        let state = match self.state {
            EngineState::NotInstalled | EngineState::NotConfigured => SourceState::NotConfigured,
            EngineState::Clean | EngineState::Infected => SourceState::Connected,
            EngineState::Error => SourceState::Error,
        };
        SourceStatus {
            source: self.engine.clone(),
            state,
            last_sync: None,
            limits: None,
            terms: None,
        }
    }

    /// Confirmed indicator when the engine reports a signature match.
    pub fn indicator(&self, sha256: &str) -> Option<Indicator> {
        if self.state != EngineState::Infected {
            return None;
        }
        let signature = self
            .signature
            .clone()
            .unwrap_or_else(|| "sin nombre".into());
        Some(Indicator {
            id: format!("engine_{}_detection", self.engine),
            kind: "engine_detection".into(),
            title: format!("Detección de {}", self.engine),
            detail: format!("{} reporta la firma '{signature}'.", self.engine),
            severity: RiskLevel::Critical,
            confidence: Confidence::Confirmed,
            evidence: vec![Evidence {
                label: "SHA-256".into(),
                value: sha256.to_string(),
                source: format!("engine:{}", self.engine),
            }],
        })
    }
}

/// Finds an executable named `name` on `PATH`. Does not run it. Returns the path for internal use only.
pub fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    std::env::split_paths(&path_var)
        .map(|dir| dir.join(name))
        .find(|candidate| is_executable_file(candidate))
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| meta.is_file())
}

/// Detection of YARA without running it. Always `NotConfigured` when installed (no rules set).
pub fn yara_status() -> EngineResult {
    if find_in_path("yara").is_none() {
        return EngineResult {
            engine: "yara".into(),
            state: EngineState::NotInstalled,
            verdict: Verdict::NotAnalyzed,
            detail: "YARA no está instalado en PATH. No se ha ejecutado.".into(),
            signature: None,
        };
    }
    EngineResult {
        engine: "yara".into(),
        state: EngineState::NotConfigured,
        verdict: Verdict::NotAnalyzed,
        detail: "YARA está instalado, pero no hay un conjunto de reglas configurado. No se ha ejecutado.".into(),
        signature: None,
    }
}

/// Scans the file with ClamAV's `clamscan` (fixed arguments, no shell) under `timeout`.
///
/// Exit codes: 0 means no detection, 1 means a signature matched, anything else is an error.
/// This function blocks; call it from a blocking context.
pub fn scan_with_clamav(path: &Path, timeout: Duration) -> EngineResult {
    let Some(binary) = find_in_path("clamscan") else {
        return EngineResult {
            engine: "clamav".into(),
            state: EngineState::NotInstalled,
            verdict: Verdict::NotAnalyzed,
            detail: "ClamAV (clamscan) no está instalado en PATH. No se ha ejecutado.".into(),
            signature: None,
        };
    };
    let mut child = match Command::new(&binary)
        .arg("--no-summary")
        .arg("--infected")
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => return engine_error("No se pudo iniciar clamscan."),
    };
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return engine_error("No se pudo leer la salida de clamscan.");
    };
    let reader = thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = stdout.take(MAX_ENGINE_OUTPUT).read_to_end(&mut buffer);
        buffer
    });

    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if started.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(_) => break None,
        }
    };
    let output = reader.join().unwrap_or_default();
    let Some(status) = status else {
        return engine_error("ClamAV superó el tiempo de análisis y se ha detenido.");
    };

    match status.code() {
        Some(0) => EngineResult {
            engine: "clamav".into(),
            state: EngineState::Clean,
            verdict: Verdict::NoKnownDetections,
            detail: "ClamAV no reporta detecciones con su base de firmas instalada.".into(),
            signature: None,
        },
        Some(1) => {
            let signature = parse_clamav_signature(&String::from_utf8_lossy(&output), path);
            EngineResult {
                engine: "clamav".into(),
                state: EngineState::Infected,
                verdict: Verdict::MaliciousConfirmed,
                detail: "ClamAV reporta una firma coincidente.".into(),
                signature,
            }
        }
        _ => engine_error(
            "ClamAV no ha podido completar el análisis (base de firmas o configuración).",
        ),
    }
}

fn engine_error(detail: &str) -> EngineResult {
    EngineResult {
        engine: "clamav".into(),
        state: EngineState::Error,
        verdict: Verdict::Unknown,
        detail: detail.into(),
        signature: None,
    }
}

/// Extracts the signature from a line shaped `<path>: <Signature> FOUND`. The path prefix is removed
/// by exact match, so colons inside the path do not confuse the parser.
fn parse_clamav_signature(output: &str, path: &Path) -> Option<String> {
    let path_text = path.to_string_lossy();
    output.lines().find_map(|line| {
        let rest = line.strip_prefix(path_text.as_ref())?.strip_prefix(": ")?;
        let signature = rest.strip_suffix(" FOUND")?;
        Some(signature.trim().to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_clamav_found_line() {
        let path = Path::new("/tmp/a: b.exe");
        let out = "/tmp/a: b.exe: Win.Test.EICAR_HDB-1 FOUND\n";
        assert_eq!(
            parse_clamav_signature(out, path).as_deref(),
            Some("Win.Test.EICAR_HDB-1")
        );
        assert_eq!(parse_clamav_signature("", path), None);
    }

    #[test]
    fn missing_engines_are_not_analyzed() {
        // Use a name that cannot exist on PATH to exercise the absent branch deterministically.
        assert!(find_in_path("katia-definitely-missing-engine-xyz").is_none());
        let result = scan_with_clamav(Path::new("/nonexistent"), Duration::from_secs(1));
        if result.state == EngineState::NotInstalled {
            assert_eq!(result.verdict, Verdict::NotAnalyzed);
        }
    }
}
