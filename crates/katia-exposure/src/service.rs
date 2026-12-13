//! Orchestration of exposure checks. Tauri-free: the command layer passes the pool, the secret
//! store, the audit sink, the cache and the settings.
//!
//! Flow for every check that transmits data:
//! 1. `prepare_check` validates the input and returns a preview of exactly what is sent and where.
//!    The raw value is kept in memory only.
//! 2. `run_check` (the user's confirmation) records the consent, then performs the check.
//!    `cancel_check` discards the preview and records the refusal.
//!
//! Offline mode (`AppSettings.offline_mode`) performs no network request at all: only cached data
//! is shown, labelled with its age.

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use katia_audit::{AuditActor, AuditEvent, AuditOutcome, AuditSink};
use katia_core::cache::{CacheEntry, TtlCache};
use katia_core::config::AppSettings;
use katia_core::permissions::{Permission, PermissionSet};
use katia_core::result::{RiskLevel, SourceState, SourceStatus};
use katia_core::secrets::{Secret, SecretKey, SecretStore};
use katia_core::tools::{ToolCategory, ToolDescriptor, authorize};
use katia_core::{AnalysisResult, KatiaError, KatiaResult, Verdict};
use katia_database::cache::SqliteCache;
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::analysis::{self, base_limitations};
use crate::dns;
use crate::generic::{GenericHttpAdapter, GenericHttpConfig};
use crate::hibp::HibpAdapter;
use crate::model::{
    AlertItem, CheckInput, CheckKind, CheckPreview, CheckSummary, ExposureAlert, ExposureReport,
    OwnershipChallenge, PreviewField, ProviderInput, ProviderKind, ProviderView,
};
use crate::normalize;
use crate::ownership;
use crate::pending::{PREVIEW_TTL, store as pending_store};
use crate::provider::{BreachRecord, ExposureProvider, ProviderDescriptor};
use crate::repo::{self, CheckRow, ProviderConfig, ProviderRow};

const CACHE_NAMESPACE: &str = "exposure";
const BREACH_CACHE_TTL: Duration = Duration::hours(24);
const MAX_LABEL_LEN: usize = 80;

// ---------- adapters ----------

/// Concrete adapter built from a stored provider. Dispatch is explicit (no trait objects).
pub enum Adapter {
    Hibp(HibpAdapter),
    Generic(GenericHttpAdapter),
}

impl Adapter {
    pub fn from_row(row: &ProviderRow) -> KatiaResult<Self> {
        match row.kind {
            ProviderKind::Hibp => Ok(Self::Hibp(HibpAdapter)),
            ProviderKind::GenericHttp => {
                let config = row
                    .config
                    .generic
                    .clone()
                    .ok_or_else(|| {
                        KatiaError::Config("proveedor genérico sin configuración".into())
                    })?
                    .validated()?;
                Ok(Self::Generic(GenericHttpAdapter {
                    label: row.label.clone(),
                    config,
                }))
            }
        }
    }
}

impl ExposureProvider for Adapter {
    fn descriptor(&self) -> ProviderDescriptor {
        match self {
            Self::Hibp(a) => a.descriptor(),
            Self::Generic(a) => a.descriptor(),
        }
    }

    async fn lookup_email(
        &self,
        email: &str,
        api_key: Option<&Secret>,
    ) -> KatiaResult<Vec<BreachRecord>> {
        match self {
            Self::Hibp(a) => a.lookup_email(email, api_key).await,
            Self::Generic(a) => a.lookup_email(email, api_key).await,
        }
    }

    async fn lookup_domain(
        &self,
        domain: &str,
        api_key: Option<&Secret>,
    ) -> KatiaResult<Vec<BreachRecord>> {
        match self {
            Self::Hibp(a) => a.lookup_domain(domain, api_key).await,
            Self::Generic(a) => a.lookup_domain(domain, api_key).await,
        }
    }

    fn requires_api_key(&self) -> bool {
        match self {
            Self::Hibp(a) => a.requires_api_key(),
            Self::Generic(a) => a.requires_api_key(),
        }
    }
}

// ---------- secrets (blocking keyring calls run off the async runtime) ----------

async fn store_secret(
    secrets: Arc<dyn SecretStore>,
    key: SecretKey,
    secret: Secret,
) -> KatiaResult<()> {
    tokio::task::spawn_blocking(move || secrets.store(&key, &secret))
        .await
        .map_err(|_| KatiaError::Internal("tarea de secretos interrumpida".into()))?
}

async fn load_secret(secrets: Arc<dyn SecretStore>, name: &str) -> KatiaResult<Option<Secret>> {
    let key = SecretKey::new(name)?;
    tokio::task::spawn_blocking(move || secrets.load(&key))
        .await
        .map_err(|_| KatiaError::Internal("tarea de secretos interrumpida".into()))?
}

async fn delete_secret(secrets: Arc<dyn SecretStore>, name: &str) -> KatiaResult<()> {
    let key = SecretKey::new(name)?;
    tokio::task::spawn_blocking(move || secrets.delete(&key))
        .await
        .map_err(|_| KatiaError::Internal("tarea de secretos interrumpida".into()))?
}

// ---------- providers ----------

pub async fn list_providers(pool: &SqlitePool) -> KatiaResult<Vec<ProviderView>> {
    Ok(repo::list_providers(pool)
        .await?
        .iter()
        .map(ProviderRow::view)
        .collect())
}

pub async fn save_provider<A: AuditSink>(
    pool: &SqlitePool,
    secrets: Arc<dyn SecretStore>,
    audit: &A,
    input: ProviderInput,
) -> KatiaResult<ProviderView> {
    let label = input.label.trim().to_string();
    if label.is_empty() || label.chars().count() > MAX_LABEL_LEN {
        return Err(KatiaError::InvalidInput(
            "el nombre del proveedor no es válido".into(),
        ));
    }
    let existing = match &input.id {
        Some(id) => Some(
            repo::get_provider(pool, id)
                .await?
                .ok_or_else(|| KatiaError::NotFound("proveedor".into()))?,
        ),
        None => None,
    };
    let (base_url, generic) = match input.kind {
        ProviderKind::Hibp => (None, None),
        ProviderKind::GenericHttp => {
            let config: GenericHttpConfig = input
                .generic
                .clone()
                .ok_or_else(|| {
                    KatiaError::InvalidInput("falta la configuración del proveedor".into())
                })?
                .validated()?;
            (Some(config.base_url.clone()), Some(config))
        }
    };
    if input.enabled && !input.authorization_confirmed {
        return Err(KatiaError::PermissionDenied(
            "confirma que tienes autorización para usar este proveedor antes de habilitarlo".into(),
        ));
    }

    let id = existing
        .as_ref()
        .map(|e| e.id.clone())
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let now = Utc::now();
    let mut secret_ref = existing.as_ref().and_then(|e| e.secret_ref.clone());
    if input.clear_api_key
        && let Some(name) = secret_ref.take()
    {
        delete_secret(Arc::clone(&secrets), &name).await?;
    }
    if let Some(key) = input
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
    {
        let name = format!("exposure/{id}");
        let secret = Secret::new(key)?;
        store_secret(Arc::clone(&secrets), SecretKey::new(&name)?, secret).await?;
        secret_ref = Some(name);
    }

    let row = ProviderRow {
        id: id.clone(),
        kind: input.kind,
        label,
        base_url,
        enabled: input.enabled,
        config: ProviderConfig {
            authorization_confirmed: input.authorization_confirmed,
            generic,
        },
        secret_ref,
        created_at: existing.as_ref().map(|e| e.created_at).unwrap_or(now),
        updated_at: now,
    };
    repo::upsert_provider(pool, &row).await?;
    audit
        .record(
            AuditEvent::new(
                AuditActor::User,
                "exposure.provider_saved",
                AuditOutcome::Success,
            )
            .with_tool("exposure")
            .with_target("exposure_provider", id)
            .with_detail(format!(
                "kind={}, enabled={}",
                row.kind.as_db(),
                row.enabled
            )),
        )
        .await?;
    Ok(row.view())
}

pub async fn delete_provider<A: AuditSink>(
    pool: &SqlitePool,
    secrets: Arc<dyn SecretStore>,
    audit: &A,
    id: &str,
) -> KatiaResult<()> {
    let existing = repo::get_provider(pool, id)
        .await?
        .ok_or_else(|| KatiaError::NotFound("proveedor".into()))?;
    if let Some(name) = &existing.secret_ref {
        delete_secret(secrets, name).await?;
    }
    repo::delete_provider(pool, id).await?;
    audit
        .record(
            AuditEvent::new(
                AuditActor::User,
                "exposure.provider_deleted",
                AuditOutcome::Success,
            )
            .with_tool("exposure")
            .with_target("exposure_provider", id),
        )
        .await?;
    Ok(())
}

// ---------- domain ownership ----------

/// Starts the ownership procedure: generates the token and stores the pending challenge.
/// Nothing is transmitted in this step; the DNS query happens in a previewed check.
pub async fn ownership_start(
    pool: &SqlitePool,
    domain_input: &str,
) -> KatiaResult<OwnershipChallenge> {
    let domain = normalize::domain(domain_input)?;
    let now = Utc::now();
    let token = ownership::new_token();
    let expires_at = ownership::challenge_expiry(now);
    repo::upsert_challenge(pool, &domain, &token, now, expires_at).await?;
    let record_name = ownership::record_name(&domain);
    let record_value = ownership::record_value(&token);
    Ok(OwnershipChallenge {
        domain,
        instructions: vec![
            format!("Crea un registro TXT llamado {record_name} con el valor {record_value}."),
            "Solo necesitas publicar ese registro en el DNS del dominio. No compartas contraseñas ni credenciales del proveedor de DNS.".into(),
            "La propagación puede tardar desde minutos hasta varias horas.".into(),
            format!("Después, ejecuta la comprobación de propiedad. El desafío caduca el {}.", expires_at.format("%Y-%m-%d")),
        ],
        record_name,
        record_value,
        expires_at,
    })
}

/// Whether the domain has a valid, not expired ownership verification.
async fn ownership_valid(pool: &SqlitePool, domain: &str, now: DateTime<Utc>) -> KatiaResult<bool> {
    Ok(repo::get_verification(pool, domain)
        .await?
        .is_some_and(|v| v.verified && v.expires_at > now))
}

// ---------- prepare / cancel ----------

fn consent_key(kind: CheckKind, provider_id: Option<&str>) -> String {
    format!(
        "external_transmission:exposure:{}:{}",
        kind.as_db(),
        provider_id.unwrap_or("dns")
    )
}

pub async fn prepare_check<A: AuditSink>(
    pool: &SqlitePool,
    audit: &A,
    settings: &AppSettings,
    input: CheckInput,
) -> KatiaResult<CheckPreview> {
    let now = Utc::now();
    let (value, target_display) = match input.kind {
        CheckKind::Email => {
            let email = normalize::email(&input.value)?;
            let display = normalize::mask_email(&email);
            (email, display)
        }
        _ => {
            let domain = normalize::domain(&input.value)?;
            (domain.clone(), domain)
        }
    };
    let target_ref = normalize::target_ref(&value);

    let provider = match input.kind {
        CheckKind::Email | CheckKind::DomainBreach => {
            let id = input.provider_id.as_deref().ok_or_else(|| {
                KatiaError::InvalidInput("selecciona un proveedor de comprobación".into())
            })?;
            let row = repo::get_provider(pool, id)
                .await?
                .ok_or_else(|| KatiaError::NotFound("proveedor".into()))?;
            if !row.enabled {
                return Err(KatiaError::PermissionDenied(
                    "el proveedor está deshabilitado".into(),
                ));
            }
            if !row.config.authorization_confirmed {
                return Err(KatiaError::PermissionDenied(
                    "el proveedor no tiene confirmada la autorización de uso".into(),
                ));
            }
            Some(row)
        }
        CheckKind::DomainDns => None,
        CheckKind::DomainOwnership => {
            let verification = repo::get_verification(pool, &value).await?.ok_or_else(|| {
                KatiaError::InvalidInput(
                    "inicia primero el procedimiento de verificación del dominio".into(),
                )
            })?;
            if !verification.verified && verification.expires_at <= now {
                return Err(KatiaError::InvalidInput(
                    "el desafío de verificación ha caducado; inicia de nuevo".into(),
                ));
            }
            None
        }
    };
    if input.kind == CheckKind::DomainBreach && !ownership_valid(pool, &value, now).await? {
        return Err(KatiaError::PermissionDenied(
            "el dominio debe verificarse como propio antes de comprobar filtraciones por dominio"
                .into(),
        ));
    }

    let offline = settings.offline_mode;
    let (destination, fields, mut notes) = match (&input.kind, &provider) {
        (CheckKind::Email, Some(row)) | (CheckKind::DomainBreach, Some(row)) => {
            let adapter = Adapter::from_row(row)?;
            let descriptor = adapter.descriptor();
            let (name, purpose) = if input.kind == CheckKind::Email {
                ("correo", "Buscar listados de filtraciones de esta cuenta")
            } else {
                ("dominio", "Buscar listados de filtraciones del dominio")
            };
            (
                format!("{} ({}), HTTPS", descriptor.label, descriptor.host),
                vec![PreviewField {
                    name: name.into(),
                    value: value.clone(),
                    purpose: purpose.into(),
                }],
                vec![descriptor.terms],
            )
        }
        (CheckKind::DomainDns, _) => (
            "Resolutores DNS del sistema (consulta pública de registros TXT y MX)".into(),
            vec![PreviewField {
                name: "dominio".into(),
                value: value.clone(),
                purpose: "Leer los registros SPF, DMARC y MX publicados".into(),
            }],
            Vec::new(),
        ),
        (CheckKind::DomainOwnership, _) => (
            "Resolutores DNS del sistema (consulta del registro TXT de verificación)".into(),
            vec![PreviewField {
                name: "registro".into(),
                value: ownership::record_name(&value),
                purpose: "Comprobar que el valor de verificación está publicado".into(),
            }],
            Vec::new(),
        ),
        _ => {
            return Err(KatiaError::Internal(
                "combinación de comprobación no válida".into(),
            ));
        }
    };
    if offline {
        notes.insert(
            0,
            "Modo sin conexión activo: no se transmitirá ningún dato. Solo se mostrará caché si existe, con su antigüedad.".into(),
        );
    } else {
        notes.insert(
            0,
            "Al confirmar se transmitirán exactamente los datos indicados. Tu decisión quedará registrada. Puedes cancelar ahora.".into(),
        );
    }

    let preview_id = Uuid::new_v4().to_string();
    pending_store().insert(
        preview_id.clone(),
        input.kind,
        value,
        provider.as_ref().map(|r| r.id.clone()),
    );
    audit
        .record(
            AuditEvent::new(
                AuditActor::User,
                "exposure.check_prepared",
                AuditOutcome::Success,
            )
            .with_tool(input.kind.tool_name())
            .with_target("exposure_check", target_ref)
            .with_detail(format!("offline={offline}")),
        )
        .await?;
    Ok(CheckPreview {
        preview_id,
        kind: input.kind,
        target_display,
        provider_label: provider.as_ref().map(|r| r.label.clone()),
        destination,
        fields,
        offline,
        notes,
        expires_at: now + PREVIEW_TTL,
    })
}

pub async fn cancel_check<A: AuditSink>(
    pool: &SqlitePool,
    audit: &A,
    preview_id: &str,
) -> KatiaResult<()> {
    let Ok(preview) = pending_store().take(preview_id) else {
        return Ok(());
    };
    let detail = serde_json::json!({ "decision": "cancelled" }).to_string();
    repo::insert_consent(
        pool,
        &consent_key(preview.kind, preview.provider_id.as_deref()),
        false,
        &detail,
        Utc::now(),
    )
    .await?;
    audit
        .record(
            AuditEvent::new(
                AuditActor::User,
                "exposure.check_cancelled",
                AuditOutcome::Cancelled,
            )
            .with_tool(preview.kind.tool_name()),
        )
        .await?;
    Ok(())
}

// ---------- run ----------

/// Outcome of a provider lookup, including whether the data is cached.
struct BreachOutcome {
    data: Option<Vec<BreachRecord>>,
    state: SourceState,
    last_sync: Option<DateTime<Utc>>,
    from_cache: bool,
    fetched_at: Option<DateTime<Utc>>,
    note: Option<String>,
    error: Option<KatiaError>,
}

enum Subject<'a> {
    Email(&'a str),
    Domain(&'a str),
}

fn age_text(fetched_at: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let hours = (now - fetched_at).num_hours().max(0);
    if hours < 48 {
        format!("hace {hours} h")
    } else {
        format!("hace {} días", hours / 24)
    }
}

async fn breach_lookup(
    cache: &SqliteCache,
    secrets: Arc<dyn SecretStore>,
    row: &ProviderRow,
    subject: Subject<'_>,
    cache_key: &str,
    offline: bool,
) -> KatiaResult<BreachOutcome> {
    let now = Utc::now();
    let key = format!("{}:{cache_key}", row.id);
    let cached = match cache.get(CACHE_NAMESPACE, &key).await {
        Ok(entry) => entry.and_then(|e| {
            serde_json::from_str::<Vec<BreachRecord>>(&e.value_json)
                .ok()
                .map(|data| (data, e.fetched_at))
        }),
        Err(_) => None,
    };

    if offline {
        return Ok(match cached {
            Some((data, fetched)) => BreachOutcome {
                data: Some(data),
                state: SourceState::Offline,
                last_sync: Some(fetched),
                from_cache: true,
                fetched_at: Some(fetched),
                note: Some(format!(
                    "Modo sin conexión: datos en caché {}. No están actualizados.",
                    age_text(fetched, now)
                )),
                error: None,
            },
            None => BreachOutcome {
                data: None,
                state: SourceState::Offline,
                last_sync: None,
                from_cache: false,
                fetched_at: None,
                note: Some(
                    "Modo sin conexión y sin datos en caché: la comprobación no se ha ejecutado."
                        .into(),
                ),
                error: None,
            },
        });
    }

    let adapter = Adapter::from_row(row)?;
    if adapter.requires_api_key() && row.secret_ref.is_none() {
        return Ok(BreachOutcome {
            data: None,
            state: SourceState::NotConfigured,
            last_sync: None,
            from_cache: false,
            fetched_at: None,
            note: Some(
                "Falta la clave de API del proveedor. Añádela en la configuración de exposición."
                    .into(),
            ),
            error: None,
        });
    }
    let api_key = match &row.secret_ref {
        Some(name) => load_secret(Arc::clone(&secrets), name).await?,
        None => None,
    };

    let fetched = match subject {
        Subject::Email(email) => adapter.lookup_email(email, api_key.as_ref()).await,
        Subject::Domain(domain) => adapter.lookup_domain(domain, api_key.as_ref()).await,
    };
    match fetched {
        Ok(data) => {
            if let Ok(json) = serde_json::to_string(&data) {
                let entry = CacheEntry::new(CACHE_NAMESPACE, key, json, now, BREACH_CACHE_TTL);
                if cache.put(entry).await.is_err() {
                    tracing::warn!("no se pudo guardar la caché de exposición");
                }
            }
            Ok(BreachOutcome {
                data: Some(data),
                state: SourceState::Connected,
                last_sync: Some(now),
                from_cache: false,
                fetched_at: Some(now),
                note: None,
                error: None,
            })
        }
        Err(error) => match cached {
            Some((data, fetched_at)) => Ok(BreachOutcome {
                data: Some(data),
                state: SourceState::Error,
                last_sync: Some(fetched_at),
                from_cache: true,
                fetched_at: Some(fetched_at),
                note: Some(format!(
                    "El proveedor no respondió ({}). Se muestran datos en caché {}: no están actualizados.",
                    error.code(),
                    age_text(fetched_at, now)
                )),
                error: None,
            }),
            None => Ok(BreachOutcome {
                data: None,
                state: SourceState::Error,
                last_sync: None,
                from_cache: false,
                fetched_at: None,
                note: Some("El proveedor no pudo responder; no hay datos en caché.".into()),
                error: Some(error),
            }),
        },
    }
}

fn breach_result(
    tool: &str,
    subject_text: &str,
    row: &ProviderRow,
    outcome: BreachOutcome,
) -> KatiaResult<AnalysisResult> {
    let adapter = Adapter::from_row(row)?;
    let descriptor = adapter.descriptor();
    let label = row.label.clone();
    let mut limitations = base_limitations();
    if let Some(note) = &outcome.note {
        limitations.push(note.clone());
    }
    let source = SourceStatus {
        source: label.clone(),
        state: outcome.state,
        last_sync: outcome.last_sync,
        limits: Some(descriptor.limits.clone()),
        terms: Some(descriptor.terms.clone()),
    };
    let (verdict, risk, indicators, summary) = match &outcome.data {
        Some(breaches) => {
            let indicators = analysis::breach_indicators(descriptor.slug, &label, breaches);
            let verdict = analysis::breach_verdict(breaches);
            let risk = analysis::breach_risk(breaches);
            let base = if breaches.is_empty() {
                format!(
                    "{label} no tiene listados de filtraciones para {subject_text}. Solo vale para este proveedor."
                )
            } else {
                format!(
                    "{label} lista {subject_text} en {} filtración(es). La confirmación vale solo para este proveedor.",
                    breaches.len()
                )
            };
            let summary = match outcome.fetched_at {
                Some(at) if outcome.from_cache => {
                    format!("[Datos en caché, {}] {base}", age_text(at, Utc::now()))
                }
                _ => base,
            };
            (verdict, risk, indicators, summary)
        }
        None => {
            let verdict = if outcome.error.is_some() {
                Verdict::Unknown
            } else {
                Verdict::NotAnalyzed
            };
            (
                verdict,
                RiskLevel::Unknown,
                Vec::new(),
                outcome
                    .note
                    .clone()
                    .unwrap_or_else(|| "La comprobación no se ha ejecutado.".into()),
            )
        }
    };
    let result = analysis::assemble(
        tool,
        summary,
        verdict,
        risk,
        indicators,
        vec![source],
        limitations,
    );
    Ok(result)
}

fn max_risk(indicators: &[katia_core::result::Indicator]) -> RiskLevel {
    fn rank(r: RiskLevel) -> u8 {
        match r {
            RiskLevel::Unknown | RiskLevel::Low => 0,
            RiskLevel::Medium => 1,
            RiskLevel::High => 2,
            RiskLevel::Critical => 3,
        }
    }
    indicators
        .iter()
        .map(|i| i.severity)
        .max_by_key(|r| rank(*r))
        .unwrap_or(RiskLevel::Low)
}

fn dns_result(
    domain: &str,
    offline: bool,
    snapshot: KatiaResult<dns::DnsSnapshot>,
) -> AnalysisResult {
    let tool = CheckKind::DomainDns.tool_name();
    let source = |state: SourceState| SourceStatus {
        source: "DNS del sistema".into(),
        state,
        last_sync: if state == SourceState::Connected {
            Some(Utc::now())
        } else {
            None
        },
        limits: None,
        terms: None,
    };
    let mut limitations = base_limitations();
    limitations.push("Solo comprueba SPF, DMARC y la presencia de MX. No analiza DKIM, reputación del dominio ni el contenido de los correos.".into());
    if offline {
        return analysis::assemble(
            tool,
            format!("Modo sin conexión: no se han consultado los registros DNS de {domain}."),
            Verdict::NotAnalyzed,
            RiskLevel::Unknown,
            Vec::new(),
            vec![source(SourceState::Offline)],
            limitations,
        );
    }
    match snapshot {
        Ok(snapshot) => {
            let indicators = dns::analyze(&snapshot);
            let (verdict, summary) = if indicators.is_empty() {
                (
                    Verdict::NoKnownDetections,
                    format!(
                        "Las reglas de SPF y DMARC no encuentran debilidades en {domain}. Esto no demuestra que el dominio esté libre de riesgos."
                    ),
                )
            } else {
                (
                    Verdict::SuspiciousHeuristic,
                    format!(
                        "{domain} tiene {} señal(es) heurística(s) de configuración de correo.",
                        indicators.len()
                    ),
                )
            };
            let risk = if indicators.is_empty() {
                RiskLevel::Low
            } else {
                max_risk(&indicators)
            };
            analysis::assemble(
                tool,
                summary,
                verdict,
                risk,
                indicators,
                vec![source(SourceState::Connected)],
                limitations,
            )
        }
        Err(error) => analysis::assemble(
            tool,
            format!(
                "No se han podido consultar los registros DNS de {domain}: {}.",
                error.code()
            ),
            Verdict::Unknown,
            RiskLevel::Unknown,
            Vec::new(),
            vec![source(SourceState::Error)],
            limitations,
        ),
    }
}

async fn ownership_result(
    pool: &SqlitePool,
    domain: &str,
    offline: bool,
) -> KatiaResult<AnalysisResult> {
    let tool = CheckKind::DomainOwnership.tool_name();
    let now = Utc::now();
    let verification = repo::get_verification(pool, domain).await?.ok_or_else(|| {
        KatiaError::InvalidInput("inicia primero el procedimiento de verificación".into())
    })?;
    let source = |state: SourceState| SourceStatus {
        source: "DNS del sistema".into(),
        state,
        last_sync: None,
        limits: None,
        terms: None,
    };
    let limitations = vec![
        "La verificación demuestra control del registro DNS en este momento; no prueba otras propiedades del dominio.".into(),
    ];
    if offline {
        return Ok(analysis::assemble(
            tool,
            "Modo sin conexión: la verificación de propiedad no se ha comprobado.".into(),
            Verdict::NotAnalyzed,
            RiskLevel::Unknown,
            Vec::new(),
            vec![source(SourceState::Offline)],
            limitations,
        ));
    }
    let record = ownership::record_name(domain);
    let expected = ownership::record_value(&verification.token);
    match dns::txt_contains(&record, &expected).await {
        Ok(true) => {
            repo::mark_verified(pool, domain, now, ownership::verification_expiry(now)).await?;
            Ok(analysis::assemble(
                tool,
                format!(
                    "Propiedad de {domain} verificada. La verificación es válida hasta el {}.",
                    ownership::verification_expiry(now).format("%Y-%m-%d")
                ),
                Verdict::NoKnownDetections,
                RiskLevel::Low,
                Vec::new(),
                vec![source(SourceState::Connected)],
                limitations,
            ))
        }
        Ok(false) => Ok(analysis::assemble(
            tool,
            format!(
                "No se ha encontrado el registro TXT esperado en {record}. Puede tardar en propagarse; el desafío caduca el {}.",
                verification.expires_at.format("%Y-%m-%d")
            ),
            Verdict::NotAnalyzed,
            RiskLevel::Unknown,
            Vec::new(),
            vec![source(SourceState::Connected)],
            limitations,
        )),
        Err(error) => Ok(analysis::assemble(
            tool,
            format!(
                "No se ha podido consultar el registro de verificación: {}.",
                error.code()
            ),
            Verdict::Unknown,
            RiskLevel::Unknown,
            Vec::new(),
            vec![source(SourceState::Error)],
            limitations,
        )),
    }
}

fn consent_detail(fields: &[String], destination: &str) -> String {
    serde_json::json!({
        "decision": "confirmed",
        "fields": fields,
        "destination": destination,
    })
    .to_string()
}

pub async fn run_check<A: AuditSink>(
    pool: &SqlitePool,
    secrets: Arc<dyn SecretStore>,
    audit: &A,
    cache: &SqliteCache,
    settings: &AppSettings,
    preview_id: &str,
) -> KatiaResult<ExposureReport> {
    let preview = pending_store().take(preview_id)?;
    let kind = preview.kind;
    let descriptor = tool_descriptor(kind);
    let granted =
        PermissionSet::from_iter([Permission::NetworkRead, Permission::ExternalTransmission]);
    // The user pressed "run" on the preview: that is the confirmation required for transmission.
    authorize(&descriptor, &granted, true)?;

    let offline = settings.offline_mode;
    let now = Utc::now();
    let value = preview.value.clone();
    let target_ref = normalize::target_ref(&value);
    let target_display = match kind {
        CheckKind::Email => normalize::mask_email(&value),
        _ => value.clone(),
    };
    let provider = match &preview.provider_id {
        Some(id) => Some(
            repo::get_provider(pool, id)
                .await?
                .ok_or_else(|| KatiaError::NotFound("proveedor".into()))?,
        ),
        None => None,
    };
    if let Some(row) = &provider
        && (!row.enabled || !row.config.authorization_confirmed)
    {
        return Err(KatiaError::PermissionDenied(
            "el proveedor no está habilitado y autorizado".into(),
        ));
    }

    if kind == CheckKind::DomainBreach && !ownership_valid(pool, &value, now).await? {
        return Err(KatiaError::PermissionDenied(
            "la verificación de propiedad del dominio ha caducado o no existe".into(),
        ));
    }

    if !offline {
        // Consent is recorded before any byte leaves the machine. Only field names are stored.
        let (fields, destination) = match (kind, &provider) {
            (CheckKind::Email, Some(row)) | (CheckKind::DomainBreach, Some(row)) => (
                vec![
                    if kind == CheckKind::Email {
                        "correo"
                    } else {
                        "dominio"
                    }
                    .to_string(),
                ],
                Adapter::from_row(row)?.descriptor().host,
            ),
            (CheckKind::DomainOwnership, _) => {
                (vec!["registro".to_string()], "dns-sistema".to_string())
            }
            _ => (vec!["dominio".to_string()], "dns-sistema".to_string()),
        };
        repo::insert_consent(
            pool,
            &consent_key(kind, preview.provider_id.as_deref()),
            true,
            &consent_detail(&fields, &destination),
            now,
        )
        .await?;
    }

    let (result, from_cache, fetched_at, provider_label) = match kind {
        CheckKind::Email | CheckKind::DomainBreach => {
            let row = provider
                .clone()
                .ok_or_else(|| KatiaError::InvalidInput("falta el proveedor".into()))?;
            let subject = if kind == CheckKind::Email {
                Subject::Email(&value)
            } else {
                Subject::Domain(&value)
            };
            let subject_text = if kind == CheckKind::Email {
                "esta cuenta"
            } else {
                "este dominio"
            };
            let outcome = breach_lookup(
                cache,
                Arc::clone(&secrets),
                &row,
                subject,
                &target_ref,
                offline,
            )
            .await?;
            let from_cache = outcome.from_cache;
            let fetched_at = outcome.fetched_at;
            let result = breach_result(kind.tool_name(), subject_text, &row, outcome)?;
            (result, from_cache, fetched_at, Some(row.label.clone()))
        }
        CheckKind::DomainDns => {
            let snapshot = if offline {
                Err(KatiaError::Unavailable("modo sin conexión".into()))
            } else {
                dns::query(&value).await
            };
            (dns_result(&value, offline, snapshot), false, None, None)
        }
        CheckKind::DomainOwnership => (
            ownership_result(pool, &value, offline).await?,
            false,
            None,
            None,
        ),
    };

    persist_and_diff(
        pool,
        audit,
        kind,
        &target_ref,
        &target_display,
        preview.provider_id,
        provider_label,
        result,
        from_cache,
        fetched_at,
        now,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn persist_and_diff<A: AuditSink>(
    pool: &SqlitePool,
    audit: &A,
    kind: CheckKind,
    target_ref: &str,
    target_display: &str,
    provider_id: Option<String>,
    provider_label: Option<String>,
    result: AnalysisResult,
    from_cache: bool,
    fetched_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> KatiaResult<ExposureReport> {
    let previous =
        repo::previous_comparable(pool, target_ref, kind, provider_id.as_deref(), now).await?;
    let indicator_ids: Vec<String> = result.indicators.iter().map(|i| i.id.clone()).collect();
    let id = Uuid::new_v4().to_string();
    let row = CheckRow {
        id: id.clone(),
        kind,
        target_ref: target_ref.to_string(),
        target_display: target_display.to_string(),
        provider_id,
        provider_label,
        verdict: result.verdict,
        risk: result.risk,
        from_cache,
        data_fetched_at: fetched_at,
        indicator_ids: indicator_ids.clone(),
        result: result.clone(),
        created_at: now,
    };
    repo::insert_check(pool, &row).await?;

    let mut new_alerts = Vec::new();
    if let Some(prev) = &previous {
        let added = analysis::new_items(&prev.indicator_ids, &result.indicators);
        if !added.is_empty() {
            let alert = ExposureAlert {
                id: Uuid::new_v4().to_string(),
                check_id: id.clone(),
                previous_check_id: prev.id.clone(),
                target_display: target_display.to_string(),
                new_items: added
                    .iter()
                    .map(|i| AlertItem {
                        id: i.id.clone(),
                        title: i.title.clone(),
                    })
                    .collect(),
                created_at: now,
                acknowledged: false,
            };
            repo::insert_alert(pool, &alert).await?;
            new_alerts.push(alert);
        }
    }

    audit
        .record(
            AuditEvent::new(
                AuditActor::User,
                "exposure.check_run",
                AuditOutcome::Success,
            )
            .with_tool(kind.tool_name())
            .with_target("exposure_check", target_ref.to_string())
            .with_detail(format!(
                "verdict={:?}, alerts={}",
                result.verdict,
                new_alerts.len()
            )),
        )
        .await?;

    Ok(ExposureReport {
        check: summary_of(&row),
        result,
        new_alerts,
    })
}

fn summary_of(row: &CheckRow) -> CheckSummary {
    CheckSummary {
        id: row.id.clone(),
        kind: row.kind,
        target_display: row.target_display.clone(),
        provider_label: row.provider_label.clone(),
        verdict: row.verdict,
        risk: row.risk,
        from_cache: row.from_cache,
        data_fetched_at: row.data_fetched_at,
        created_at: row.created_at,
    }
}

// ---------- history and alerts ----------

pub async fn list_checks(pool: &SqlitePool, limit: u32) -> KatiaResult<Vec<CheckSummary>> {
    Ok(repo::list_checks(pool, limit)
        .await?
        .iter()
        .map(summary_of)
        .collect())
}

pub async fn get_check(pool: &SqlitePool, id: &str) -> KatiaResult<ExposureReport> {
    let row = repo::get_check(pool, id)
        .await?
        .ok_or_else(|| KatiaError::NotFound("comprobación".into()))?;
    Ok(ExposureReport {
        check: summary_of(&row),
        result: row.result,
        new_alerts: Vec::new(),
    })
}

pub async fn list_alerts(
    pool: &SqlitePool,
    only_open: bool,
    limit: u32,
) -> KatiaResult<Vec<ExposureAlert>> {
    repo::list_alerts(pool, only_open, limit).await
}

pub async fn acknowledge_alert(pool: &SqlitePool, id: &str) -> KatiaResult<()> {
    if repo::acknowledge_alert(pool, id).await? {
        Ok(())
    } else {
        Err(KatiaError::NotFound("alerta".into()))
    }
}

// ---------- tool descriptors ----------

fn tool_descriptor(kind: CheckKind) -> ToolDescriptor {
    let (description, parameters) = match kind {
        CheckKind::Email => (
            "Comprueba listados de filtraciones de un correo en un proveedor autorizado. Transmite el correo al proveedor.",
            serde_json::json!({"type": "object", "properties": {"email": {"type": "string"}, "provider_id": {"type": "string"}}, "required": ["email", "provider_id"]}),
        ),
        CheckKind::DomainDns => (
            "Lee los registros SPF, DMARC y MX públicos de un dominio. Transmite el nombre a los resolutores DNS.",
            serde_json::json!({"type": "object", "properties": {"domain": {"type": "string"}}, "required": ["domain"]}),
        ),
        CheckKind::DomainOwnership => (
            "Comprueba el registro TXT de verificación de propiedad de un dominio.",
            serde_json::json!({"type": "object", "properties": {"domain": {"type": "string"}}, "required": ["domain"]}),
        ),
        CheckKind::DomainBreach => (
            "Comprueba listados de filtraciones de un dominio verificado como propio en un proveedor autorizado.",
            serde_json::json!({"type": "object", "properties": {"domain": {"type": "string"}, "provider_id": {"type": "string"}}, "required": ["domain", "provider_id"]}),
        ),
    };
    ToolDescriptor {
        name: kind.tool_name().to_string(),
        description: description.to_string(),
        category: ToolCategory::PersonalSecurity,
        parameters,
        permissions: vec![Permission::NetworkRead, Permission::ExternalTransmission],
        needs_internet: true,
        modifies_data: false,
        requires_confirmation: true,
    }
}

/// Tool descriptors for the registry (`build_registry` in src-tauri). Every exposure check
/// transmits data, so every descriptor requires confirmation.
pub fn tool_descriptors() -> Vec<ToolDescriptor> {
    [
        CheckKind::Email,
        CheckKind::DomainDns,
        CheckKind::DomainOwnership,
        CheckKind::DomainBreach,
    ]
    .into_iter()
    .map(tool_descriptor)
    .collect()
}
