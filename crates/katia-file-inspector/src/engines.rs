//! Engine status for the local file inspector.
//!
//! No external scanner is run here: YARA and the local antivirus engine are reported as
//! `NotConfigured` with a `NotAnalyzed` verdict. `find_in_path` only locates an executable, without
//! running it, for modules that manage their own engines. KATIA never depends on these engines.

use std::path::{Path, PathBuf};
use std::time::Duration;

use katia_core::result::{
    Confidence, Evidence, Indicator, RiskLevel, SourceState, SourceStatus, Verdict,
};
use serde::{Deserialize, Serialize};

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

/// YARA engine status for the local file inspector.
pub fn yara_status() -> EngineResult {
    EngineResult {
        engine: "yara".into(),
        state: EngineState::NotConfigured,
        verdict: Verdict::NotAnalyzed,
        detail: "Motor YARA integrado no configurado en esta vista. No se ha ejecutado.".into(),
        signature: None,
    }
}

/// Local antivirus engine status (no external binary dependency).
pub fn scan_with_clamav(_path: &Path, _timeout: Duration) -> EngineResult {
    EngineResult {
        engine: "motor_local".into(),
        state: EngineState::NotConfigured,
        verdict: Verdict::NotAnalyzed,
        detail: "No hay firmas externas cargadas para este motor local. El análisis estático de KATIA sí se ha ejecutado.".into(),
        signature: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engines_are_not_analyzed() {
        assert!(find_in_path("katia-definitely-missing-engine-xyz").is_none());
        for result in [
            yara_status(),
            scan_with_clamav(Path::new("/nonexistent"), Duration::from_secs(1)),
        ] {
            assert_eq!(result.state, EngineState::NotConfigured);
            assert_eq!(result.verdict, Verdict::NotAnalyzed);
            assert!(result.indicator("ab").is_none());
        }
    }
}
