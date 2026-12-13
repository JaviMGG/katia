//! Indicator lookup across the configured sources.
//!
//! [`lookup_indicator`] is the public reputation hook (also usable by other modules such as the
//! link inspector, without a dependency on it). Rules:
//! - Each source is queried independently; a failure is recorded for that source only.
//! - Verdict aggregation (never "safe" from absence of data):
//!   - a source-confirmed listing -> `MaliciousConfirmed`;
//!   - a listing that is only an association or a user-imported list -> `SuspiciousHeuristic`;
//!   - any provider failure without a listing -> `Unknown`;
//!   - only negative answers from the sources that ran -> `NoKnownDetections`;
//!   - nothing ran (offline, not configured, no coverage) -> `NotAnalyzed`.
//! - Remote answers are cached with a TTL. Cached data always carries its fetch date and is
//!   labelled as cached; offline, cached data is shown with its age and never as current.

use chrono::{DateTime, Duration, Utc};
use katia_core::cache::{CacheEntry, TtlCache};
use katia_core::result::{
    AnalysisResult, Confidence, Evidence, Indicator as Finding, RiskLevel, SourceState,
    SourceStatus, Verdict,
};
use katia_core::{KatiaError, KatiaResult};
use katia_database::history::{self, HistoryEntry};
use katia_integrations::adapter::SourceKind;
use katia_integrations::{Indicator, Lookup, SourceInfo, SourceManager};
use sqlx::SqlitePool;

use crate::store;

/// Tool name recorded in history and results.
pub const TOOL: &str = "threat_lookup";
/// How long a remote answer is served from the local cache before querying again.
pub fn cache_ttl() -> Duration {
    Duration::hours(6)
}

/// Options for one lookup.
#[derive(Debug, Clone, Copy)]
pub struct LookupOptions {
    /// Global offline mode (`AppSettings.offline_mode`). No remote request is made.
    pub offline: bool,
    /// The user confirmed that the indicator may be sent to remote sources.
    pub confirmed: bool,
    /// Whether remote transmission needs confirmation (`AppSettings.confirm_external_transmission`).
    pub require_confirmation: bool,
    /// Clock value used for timestamps and cache expiry. Pass `Utc::now()` in production.
    pub now: DateTime<Utc>,
}

/// Result of asking one source for one indicator.
#[derive(Debug, Clone)]
enum Outcome {
    /// Answered now.
    Fresh {
        lookup: Lookup,
        checked_at: DateTime<Utc>,
    },
    /// Served from the local cache. `fetched_at` is the real age of the data.
    Cached {
        lookup: Lookup,
        fetched_at: DateTime<Utc>,
    },
    /// The source was asked and failed. Only the stable error code is kept.
    Failed { code: &'static str },
    /// The source was not asked.
    NotRun {
        reason: &'static str,
        state: SourceState,
    },
}

/// Classifies, queries every applicable source and returns one [`AnalysisResult`].
///
/// Errors: invalid input, or `ConfirmationRequired` when the indicator would be sent to a remote
/// source without confirmation. Source failures are NOT errors; they appear in the result.
pub async fn lookup_indicator<C: TtlCache>(
    raw: &str,
    manager: &SourceManager,
    cache: &C,
    pool: &SqlitePool,
    options: LookupOptions,
) -> KatiaResult<AnalysisResult> {
    let indicator = Indicator::parse(raw)?;
    let candidates: Vec<SourceInfo> = manager
        .list(options.offline)
        .await?
        .into_iter()
        .filter(|info| manager.supports(&info.id, indicator.kind))
        .collect();

    let contacts_remote = candidates.iter().any(|info| {
        info.kind == SourceKind::Remote
            && info.state != SourceState::NotConfigured
            && info.state != SourceState::Offline
    });
    if contacts_remote && options.require_confirmation && !options.confirmed {
        return Err(KatiaError::ConfirmationRequired(TOOL.to_string()));
    }

    let mut runs = Vec::with_capacity(candidates.len());
    for info in candidates {
        let outcome = run_source(manager, cache, &indicator, &info, options).await;
        runs.push((info, outcome));
    }

    let result = build_result(&indicator, &runs, options);
    let stored = store::ensure_indicator(pool, &indicator, options.now).await?;
    store::mark_lookup(pool, &stored.id, options.now).await?;
    let entry = HistoryEntry::from_analysis(indicator.value.clone(), &result, None)?;
    history::insert(pool, &entry).await?;
    Ok(result)
}

async fn run_source<C: TtlCache>(
    manager: &SourceManager,
    cache: &C,
    indicator: &Indicator,
    info: &SourceInfo,
    options: LookupOptions,
) -> Outcome {
    if info.state == SourceState::NotConfigured {
        return Outcome::NotRun {
            reason: "no configurada",
            state: SourceState::NotConfigured,
        };
    }
    if info.kind == SourceKind::Local {
        return match manager
            .lookup_one(&info.id, indicator, options.offline)
            .await
        {
            Ok(lookup) => Outcome::Fresh {
                lookup,
                checked_at: options.now,
            },
            Err(error) => Outcome::Failed { code: error.code() },
        };
    }

    let namespace = format!("ti:{}", info.id);
    let key = format!("{}:{}", indicator.kind.as_str(), indicator.value);
    let cached = match cache.get(&namespace, &key).await {
        Ok(entry) => entry.and_then(|entry| {
            decode(&entry).map(|lookup| (entry.fetched_at, entry.is_fresh(options.now), lookup))
        }),
        Err(_) => {
            tracing::warn!("lectura de caché fallida; se consulta la fuente");
            None
        }
    };

    if options.offline {
        return match cached {
            Some((fetched_at, _, lookup)) => Outcome::Cached { lookup, fetched_at },
            None => Outcome::NotRun {
                reason: "modo sin conexión y sin datos en caché",
                state: SourceState::Offline,
            },
        };
    }
    if let Some((fetched_at, true, lookup)) = cached {
        return Outcome::Cached { lookup, fetched_at };
    }

    match manager.lookup_one(&info.id, indicator, false).await {
        Ok(lookup) => {
            match serde_json::to_string(&lookup) {
                Ok(value) => {
                    let entry = CacheEntry::new(namespace, key, value, options.now, cache_ttl());
                    if cache.put(entry).await.is_err() {
                        tracing::warn!("no se pudo guardar el resultado en caché");
                    }
                }
                Err(_) => tracing::warn!("resultado no serializable; no se guarda en caché"),
            }
            Outcome::Fresh {
                lookup,
                checked_at: options.now,
            }
        }
        Err(error) => Outcome::Failed { code: error.code() },
    }
}

fn decode(entry: &CacheEntry) -> Option<Lookup> {
    serde_json::from_str(&entry.value_json).ok()
}

fn build_result(
    indicator: &Indicator,
    runs: &[(SourceInfo, Outcome)],
    options: LookupOptions,
) -> AnalysisResult {
    let mut result = AnalysisResult::new(TOOL, "");
    result.analyzed_at = options.now;

    let mut findings: Vec<Finding> = Vec::new();
    let mut evidence: Vec<Evidence> = Vec::new();
    let mut sources: Vec<SourceStatus> = Vec::new();
    let mut limitations: Vec<String> = Vec::new();
    let mut negatives = 0usize;
    let mut failures = 0usize;
    let mut not_run = 0usize;

    for (info, outcome) in runs {
        let label = info.label.clone();
        let source_id = info.id.clone();
        sources.push(source_status(info, outcome, options));
        match outcome {
            Outcome::Fresh { lookup, .. } | Outcome::Cached { lookup, .. } => {
                let cached_at = match outcome {
                    Outcome::Cached { fetched_at, .. } => Some(*fetched_at),
                    _ => None,
                };
                match lookup {
                    Lookup::Listed {
                        confirmed,
                        summary,
                        evidence: items,
                    } => {
                        let title = match cached_at {
                            Some(_) => format!("Listado en {label} (dato en caché)"),
                            None => format!("Listado en {label}"),
                        };
                        findings.push(Finding {
                            id: format!("listing-{}", findings.len() + 1),
                            kind: "source_listing".to_string(),
                            title,
                            detail: summary.clone(),
                            severity: if *confirmed {
                                RiskLevel::High
                            } else {
                                RiskLevel::Medium
                            },
                            confidence: if *confirmed {
                                Confidence::Confirmed
                            } else {
                                Confidence::Heuristic
                            },
                            evidence: items.clone(),
                        });
                        evidence.extend(items.iter().cloned());
                    }
                    Lookup::NotListed => {
                        negatives += 1;
                        evidence.push(Evidence {
                            label: format!("consulta: {label}"),
                            value: "sin registros para este indicador".to_string(),
                            source: format!("source:{source_id}"),
                        });
                    }
                }
                if let Some(fetched_at) = cached_at {
                    limitations.push(format!(
                        "{label}: resultado de caché de {}. Puede no reflejar el estado actual.",
                        fetched_at.format("%Y-%m-%d %H:%M UTC")
                    ));
                }
            }
            Outcome::Failed { code } => {
                failures += 1;
                limitations.push(format!(
                    "{label}: fallo del proveedor ({code}). No se puede afirmar nada con esta fuente."
                ));
            }
            Outcome::NotRun { reason, .. } => {
                not_run += 1;
                limitations.push(format!("{label}: no consultada ({reason})."));
            }
        }
    }

    if let Some(host) = indicator.url_host() {
        evidence.push(Evidence {
            label: "servidor de la URL".to_string(),
            value: host.value,
            source: "local:url_parser".to_string(),
        });
    }

    let confirmed_listing = findings
        .iter()
        .any(|f| f.confidence == Confidence::Confirmed);
    let any_listing = !findings.is_empty();
    let (verdict, risk, summary) = if confirmed_listing {
        (
            Verdict::MaliciousConfirmed,
            RiskLevel::High,
            "Una fuente verificable marca este indicador como malicioso.",
        )
    } else if any_listing {
        (
            Verdict::SuspiciousHeuristic,
            RiskLevel::Medium,
            "Hay coincidencias sin confirmar por una fuente verificable. Revise la evidencia.",
        )
    } else if failures > 0 {
        (
            Verdict::Unknown,
            RiskLevel::Unknown,
            "No se puede determinar: al menos una fuente ha fallado.",
        )
    } else if negatives > 0 {
        (
            Verdict::NoKnownDetections,
            RiskLevel::Unknown,
            "Las fuentes consultadas no tienen registros de este indicador. No equivale a seguro.",
        )
    } else {
        (
            Verdict::NotAnalyzed,
            RiskLevel::Unknown,
            "No se ha consultado ninguna fuente para este indicador.",
        )
    };

    result.verdict = verdict;
    result.risk = risk;
    result.summary = summary.to_string();
    result.indicators = findings;
    result.evidence = evidence;
    result.sources = sources;
    result.limitations.push(
        "Sin detecciones conocidas no equivale a seguro: solo indica que las fuentes consultadas no tienen registros."
            .to_string(),
    );
    if options.offline {
        result.limitations.push(
            "Modo sin conexión activo: las fuentes remotas no se han consultado en esta ejecución."
                .to_string(),
        );
    }
    result.limitations.append(&mut limitations);
    if not_run == runs.len() && !runs.is_empty() {
        result
            .limitations
            .push("Ninguna fuente aplicable estaba disponible para este indicador.".to_string());
    }
    result.recommendations = recommendations(verdict);
    result
}

fn recommendations(verdict: Verdict) -> Vec<String> {
    let items: &[&str] = match verdict {
        Verdict::MaliciousConfirmed => &[
            "No abra el recurso. Aísle el equipo si ya interactuó con él.",
            "Compruebe si otros sistemas han contactado con este indicador.",
        ],
        Verdict::SuspiciousHeuristic => &[
            "Verifique la evidencia antes de actuar; la coincidencia no está confirmada.",
            "Busque el indicador en fuentes adicionales antes de bloquearlo.",
        ],
        Verdict::Unknown => &[
            "Revise la conexión y el estado de las fuentes en la pantalla de integraciones.",
            "Repita la consulta más tarde.",
        ],
        Verdict::NoKnownDetections => &[
            "Documente la consulta y mantenga la vigilancia: la ausencia de registros puede cambiar.",
        ],
        Verdict::NotAnalyzed => {
            &["Configure al menos una fuente o importe una lista local para poder consultar."]
        }
    };
    items.iter().map(|s| (*s).to_string()).collect()
}

fn source_status(info: &SourceInfo, outcome: &Outcome, options: LookupOptions) -> SourceStatus {
    let (state, last_sync) = match outcome {
        Outcome::Fresh { checked_at, .. } => (SourceState::Connected, Some(*checked_at)),
        Outcome::Cached { fetched_at, .. } => {
            let state = if options.offline && info.kind == SourceKind::Remote {
                SourceState::Offline
            } else {
                SourceState::Connected
            };
            (state, Some(*fetched_at))
        }
        Outcome::Failed { .. } => (SourceState::Error, info.last_sync),
        Outcome::NotRun { state, .. } => (*state, info.last_sync),
    };
    SourceStatus {
        source: info.id.clone(),
        state,
        last_sync,
        limits: Some(info.limits.clone()),
        terms: Some(info.terms.clone()),
    }
}

/// Reads recent lookups from history, newest first. Only entries produced by [`lookup_indicator`].
pub async fn recent_lookups(pool: &SqlitePool, limit: u32) -> KatiaResult<Vec<RecentLookup>> {
    let entries = history::list_recent(pool, limit).await?;
    Ok(entries
        .into_iter()
        .filter(|entry| entry.tool == TOOL)
        .filter_map(|entry| {
            let result: AnalysisResult =
                serde_json::from_str(entry.result_json.as_deref()?).ok()?;
            Some(RecentLookup {
                id: entry.id.to_string(),
                title: entry.title,
                created_at: entry.created_at,
                result,
            })
        })
        .collect())
}

/// One entry of the lookup history.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct RecentLookup {
    pub id: String,
    pub title: String,
    pub created_at: DateTime<Utc>,
    pub result: AnalysisResult,
}
