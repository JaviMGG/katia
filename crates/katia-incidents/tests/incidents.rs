//! Integration tests against a real SQLite database (migrations applied) in a temporary directory.
//! Fixtures are generated inside each test; no external samples are used.

use std::fs;
use std::path::{Path, PathBuf};

use katia_core::KatiaError;
use katia_core::result::{AnalysisResult, Confidence, Evidence, Indicator, RiskLevel, Verdict};
use katia_core::safe_fs;
use katia_database::Database;
use katia_database::audit::{SqliteAuditSink, list_recent};
use katia_incidents::export;
use katia_incidents::model::{
    CasePatch, Category, EntityKind, EntityRef, EvidenceKind, EvidencePatch, ExportFormat, NewCase,
    NewEvidence, NewRelation, NewTimelineEntry, Priority, RelationKind, TimelinePatch,
};
use katia_incidents::service::{ImportOptions, IncidentService, import_analysis_result};
use katia_incidents::vault::sha256_hex;
use tempfile::TempDir;
use uuid::Uuid;

type Service = IncidentService<SqliteAuditSink>;

struct Fixture {
    _dir: TempDir,
    root: PathBuf,
    db: Database,
    service: Service,
}

async fn setup() -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().to_path_buf();
    let db = Database::open(&root.join("katia.sqlite3"))
        .await
        .expect("database");
    let service = IncidentService::new(
        db.pool().clone(),
        SqliteAuditSink::new(db.pool().clone()),
        root.join("vault"),
    );
    Fixture {
        _dir: dir,
        root,
        db,
        service,
    }
}

fn new_case(name: &str) -> NewCase {
    NewCase {
        name: name.to_string(),
        description: Some("Descripción de prueba".into()),
        opened_on: Some("2026-12-01".into()),
        status: None,
        priority: Priority::High,
        category: Category::Phishing,
        observations: None,
    }
}

fn manual(kind: EvidenceKind, label: &str, value: Option<&str>) -> NewEvidence {
    NewEvidence {
        kind,
        label: label.into(),
        value: value.map(str::to_string),
        origin: Some("Prueba".into()),
        notes: None,
    }
}

fn write_file(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, bytes).expect("write fixture");
    path
}

fn png_bytes() -> Vec<u8> {
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    bytes.extend_from_slice(b"fixture pixels");
    bytes
}

fn sample_result() -> AnalysisResult {
    let mut result = AnalysisResult::new("link_inspector", "Enlace sospechoso por heurística");
    result.verdict = Verdict::SuspiciousHeuristic;
    result.risk = RiskLevel::Medium;
    result.indicators.push(Indicator {
        id: "ip_as_hostname".into(),
        kind: "ip_as_hostname".into(),
        title: "Host con dirección IP".into(),
        detail: "El host es una IP literal.".into(),
        severity: RiskLevel::Medium,
        confidence: Confidence::Heuristic,
        evidence: vec![Evidence {
            label: "host".into(),
            value: "203.0.113.7".into(),
            source: "local:url_parser".into(),
        }],
    });
    result
}

#[tokio::test]
async fn cases_get_generated_identifiers_and_history() {
    let fixture = setup().await;
    let case = fixture
        .service
        .create_case(new_case("Phishing bancario"))
        .await
        .expect("create");
    assert!(
        katia_incidents::validate::is_case_identifier(&case.identifier),
        "{}",
        case.identifier
    );
    assert!(case.identifier.starts_with("INC-20261201-"));

    let unchanged = fixture
        .service
        .update_case(
            case.id,
            CasePatch {
                name: Some("Phishing bancario".into()),
                ..Default::default()
            },
        )
        .await
        .expect("noop update");
    assert_eq!(unchanged.name, case.name);

    let updated = fixture
        .service
        .update_case(
            case.id,
            CasePatch {
                status: Some(katia_incidents::model::CaseStatus::Contained),
                priority: Some(Priority::Critical),
                ..Default::default()
            },
        )
        .await
        .expect("update");
    assert_eq!(updated.priority, Priority::Critical);

    let detail = fixture.service.get_case(case.id).await.expect("detail");
    let fields: Vec<_> = detail
        .history
        .iter()
        .filter_map(|c| c.field.clone())
        .collect();
    assert_eq!(fields, vec!["status".to_string(), "priority".to_string()]);
    assert_eq!(detail.history[0].action, "created");
    assert_eq!(detail.history[1].old_value.as_deref(), Some("open"));
    assert_eq!(detail.history[1].new_value.as_deref(), Some("contained"));

    let summaries = fixture.service.list_cases().await.expect("list");
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].identifier, case.identifier);

    let events = list_recent(fixture.db.pool(), 50).await.expect("audit");
    assert!(events.iter().any(|e| e.action == "incident.case_created"));
    assert!(events.iter().any(|e| e.action == "incident.case_updated"
        && e.detail.as_deref() == Some("campos: status, priority")));
}

#[tokio::test]
async fn manual_indicators_are_normalized_and_invalid_ones_rejected() {
    let fixture = setup().await;
    let case = fixture
        .service
        .create_case(new_case("Indicadores"))
        .await
        .expect("create");
    let hash = fixture
        .service
        .add_manual_evidence(
            case.id,
            manual(EvidenceKind::Hash, "Muestra", Some(&"AB".repeat(32))),
        )
        .await
        .expect("hash");
    assert_eq!(hash.value.as_deref(), Some("ab".repeat(32).as_str()));
    assert!(hash.reference.starts_with("EV-") && hash.reference.len() == 15);

    fixture
        .service
        .add_manual_evidence(
            case.id,
            manual(EvidenceKind::Domain, "C2", Some("Evil.Example.COM.")),
        )
        .await
        .expect("domain");
    assert!(
        fixture
            .service
            .add_manual_evidence(
                case.id,
                manual(EvidenceKind::Domain, "Mal", Some("no_dominio"))
            )
            .await
            .is_err()
    );
    assert!(
        fixture
            .service
            .add_manual_evidence(
                case.id,
                manual(EvidenceKind::Url, "URL", Some("https://u:p@x.example/"))
            )
            .await
            .is_err()
    );
    assert!(
        fixture
            .service
            .add_manual_evidence(case.id, manual(EvidenceKind::Ip, "IP", Some("10.0.0.300")))
            .await
            .is_err()
    );
    let note_without_body = fixture
        .service
        .add_manual_evidence(case.id, manual(EvidenceKind::Note, "Nota", None))
        .await;
    assert!(matches!(
        note_without_body,
        Err(KatiaError::InvalidInput(_))
    ));

    let detail = fixture.service.get_case(case.id).await.expect("detail");
    assert_eq!(detail.evidence.len(), 2);
    assert_eq!(detail.indicators.len(), 2);
    assert!(detail.indicators.iter().all(|i| i.confidence.is_none()));
}

#[tokio::test]
async fn file_import_hashes_copies_and_never_alters_the_original() {
    let fixture = setup().await;
    let case = fixture
        .service
        .create_case(new_case("Archivo"))
        .await
        .expect("create");
    let source_dir = fixture.root.join("origen");
    fs::create_dir_all(&source_dir).expect("dir");
    let content = b"MZ-like fixture bytes, not a real binary".to_vec();
    let original = write_file(&source_dir, "adjunto.docx", &content);
    let before = fs::read(&original).expect("read");
    let validated = safe_fs::validate_regular_file(&original, 10_000_000).expect("validated");

    let item = fixture
        .service
        .import_file(
            case.id,
            &validated,
            10_000_000,
            ImportOptions {
                kind: EvidenceKind::File,
                label: None,
                origin: "Correo reenviado por el usuario".into(),
                store_copy: true,
            },
        )
        .await
        .expect("import");

    let expected = sha256_hex(&content);
    assert_eq!(item.sha256.as_deref(), Some(expected.as_str()));
    assert_eq!(item.value.as_deref(), Some("adjunto.docx"));
    assert!(item.stored_copy);
    assert_eq!(item.file_size, Some(content.len() as u64));
    assert_eq!(
        fs::read(&original).expect("reread"),
        before,
        "original must be unchanged"
    );

    let vault_copy = fixture
        .root
        .join("vault")
        .join(&case.identifier)
        .join(format!("{}.bin", item.reference));
    assert_eq!(fs::read(&vault_copy).expect("copy"), content);
    assert!(
        fs::metadata(&vault_copy)
            .expect("meta")
            .permissions()
            .readonly()
    );

    let detail = fixture.service.get_case(case.id).await.expect("detail");
    assert_eq!(
        detail.evidence[0].sha256.as_deref(),
        Some(expected.as_str())
    );
    assert_eq!(detail.indicators[0].indicator_type, "file");
    assert_eq!(detail.indicators[0].value, expected);
}

#[tokio::test]
async fn screenshots_must_be_images_and_integrity_fields_are_frozen() {
    let fixture = setup().await;
    let case = fixture
        .service
        .create_case(new_case("Capturas"))
        .await
        .expect("create");
    let dir = fixture.root.join("capturas");
    fs::create_dir_all(&dir).expect("dir");
    let text = write_file(&dir, "nota.png", b"this is text, not a PNG");
    let text_file = safe_fs::validate_regular_file(&text, 1_000_000).expect("valid");
    let rejected = fixture
        .service
        .import_file(
            case.id,
            &text_file,
            1_000_000,
            ImportOptions {
                kind: EvidenceKind::Screenshot,
                label: None,
                origin: "Pantalla".into(),
                store_copy: false,
            },
        )
        .await;
    assert!(matches!(rejected, Err(KatiaError::InvalidInput(_))));

    let image = write_file(&dir, "captura.png", &png_bytes());
    let image_file = safe_fs::validate_regular_file(&image, 1_000_000).expect("valid");
    let shot = fixture
        .service
        .import_file(
            case.id,
            &image_file,
            1_000_000,
            ImportOptions {
                kind: EvidenceKind::Screenshot,
                label: Some("Pantalla del login".into()),
                origin: "Navegador".into(),
                store_copy: false,
            },
        )
        .await
        .expect("screenshot");
    assert_eq!(shot.media_type.as_deref(), Some("image/png"));
    assert!(!shot.stored_copy);

    // Integrity fields cannot be changed even with direct SQL.
    let direct = sqlx::query("UPDATE incident_evidence SET sha256 = ?1 WHERE id = ?2")
        .bind("0".repeat(64))
        .bind(shot.id.to_string())
        .execute(fixture.db.pool())
        .await;
    assert!(direct.is_err(), "integrity trigger must abort the update");
    let delete = sqlx::query("DELETE FROM incident_evidence WHERE id = ?1")
        .bind(shot.id.to_string())
        .execute(fixture.db.pool())
        .await;
    assert!(delete.is_err(), "evidence cannot be deleted");
}

#[tokio::test]
async fn analysis_results_are_imported_with_their_verdict() {
    let fixture = setup().await;
    let case = fixture
        .service
        .create_case(new_case("Resultados"))
        .await
        .expect("create");
    let result = sample_result();
    let item = import_analysis_result(&fixture.service, case.id, &result)
        .await
        .expect("import result");
    assert_eq!(item.kind, EvidenceKind::AnalysisResult);
    assert_eq!(item.verdict, Some(Verdict::SuspiciousHeuristic));
    assert_eq!(
        item.result.as_ref().map(|r| r.summary.clone()),
        Some(result.summary.clone())
    );

    let detail = fixture.service.get_case(case.id).await.expect("detail");
    let indicator = detail.indicators.first().expect("indicator from result");
    assert_eq!(indicator.confidence, Some(Confidence::Heuristic));
    assert_eq!(indicator.verdict, Some(Verdict::SuspiciousHeuristic));
    assert_eq!(indicator.indicator_type, "ip_as_hostname");

    let bad = AnalysisResult::new("Bad Tool", "x");
    assert!(
        import_analysis_result(&fixture.service, case.id, &bad)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn removals_are_soft_and_recorded() {
    let fixture = setup().await;
    let case = fixture
        .service
        .create_case(new_case("Retiradas"))
        .await
        .expect("create");
    let item = fixture
        .service
        .add_manual_evidence(
            case.id,
            manual(EvidenceKind::Ip, "Servidor", Some("203.0.113.9")),
        )
        .await
        .expect("ip");
    let renamed = fixture
        .service
        .update_evidence(
            case.id,
            item.id,
            EvidencePatch {
                label: Some("Servidor C2".into()),
                ..Default::default()
            },
        )
        .await
        .expect("rename");
    assert_eq!(renamed.label, "Servidor C2");

    assert!(
        fixture
            .service
            .remove_evidence(case.id, item.id, "   ")
            .await
            .is_err()
    );
    fixture
        .service
        .remove_evidence(case.id, item.id, "Falso positivo confirmado")
        .await
        .expect("remove");

    let detail = fixture.service.get_case(case.id).await.expect("detail");
    let kept = &detail.evidence[0];
    assert!(kept.removed.is_some(), "removed item stays visible");
    assert_eq!(kept.value.as_deref(), Some("203.0.113.9"));
    assert!(
        detail.indicators.is_empty(),
        "removed evidence is not an active indicator"
    );
    assert!(
        detail.history.iter().any(|c| c.action == "removed"
            && c.new_value.as_deref() == Some("Falso positivo confirmado"))
    );
    assert!(
        fixture
            .service
            .update_evidence(
                case.id,
                item.id,
                EvidencePatch {
                    notes: Some("x".into()),
                    ..Default::default()
                }
            )
            .await
            .is_err()
    );
}

#[tokio::test]
async fn timeline_is_ordered_by_utc_time_and_edits_are_logged() {
    let fixture = setup().await;
    let case = fixture
        .service
        .create_case(new_case("Cronología"))
        .await
        .expect("create");
    let late = fixture
        .service
        .add_timeline_entry(case.id, timeline("2026-12-02T09:00", "Clic en el enlace"))
        .await
        .expect("late");
    let early = fixture
        .service
        .add_timeline_entry(
            case.id,
            timeline("2026-12-01T12:30:00+02:00", "Correo recibido"),
        )
        .await
        .expect("early");
    assert!(
        fixture
            .service
            .add_timeline_entry(case.id, timeline("mañana", "Mal"))
            .await
            .is_err()
    );

    let edited = fixture
        .service
        .update_timeline_entry(
            case.id,
            late.id,
            TimelinePatch {
                description: Some("Cliente en equipo de finanzas".into()),
                ..Default::default()
            },
        )
        .await
        .expect("edit");
    assert_eq!(edited.description, "Cliente en equipo de finanzas");

    let detail = fixture.service.get_case(case.id).await.expect("detail");
    let order: Vec<_> = detail.timeline.iter().map(|t| t.id).collect();
    assert_eq!(order, vec![early.id, late.id]);
    assert!(
        detail
            .history
            .iter()
            .any(|c| c.entity_kind == "timeline" && c.field.as_deref() == Some("description"))
    );
}

fn timeline(occurred_at: &str, event: &str) -> NewTimelineEntry {
    NewTimelineEntry {
        occurred_at: occurred_at.into(),
        event: event.into(),
        evidence_id: None,
        author: "Analista".into(),
        source: "Correo".into(),
        description: None,
    }
}

#[tokio::test]
async fn relations_check_their_endpoints() {
    let fixture = setup().await;
    let case = fixture
        .service
        .create_case(new_case("Relaciones"))
        .await
        .expect("create");
    let entry = fixture
        .service
        .add_timeline_entry(case.id, timeline("2026-12-01T10:00", "Evento"))
        .await
        .expect("event");
    let domain = EntityRef {
        kind: EntityKind::Domain,
        value: "Evil.example.com".into(),
    };
    let ip = EntityRef {
        kind: EntityKind::Ip,
        value: "203.0.113.7".into(),
    };
    let relation = fixture
        .service
        .add_relation(
            case.id,
            NewRelation {
                from: domain.clone(),
                to: ip,
                relation: RelationKind::ResolvesTo,
                note: Some("DNS A".into()),
            },
        )
        .await
        .expect("relation");
    assert_eq!(relation.from.value, "evil.example.com");

    let bad_event = NewRelation {
        from: EntityRef {
            kind: EntityKind::Event,
            value: Uuid::new_v4().to_string(),
        },
        to: domain.clone(),
        relation: RelationKind::RelatedTo,
        note: None,
    };
    assert!(
        fixture
            .service
            .add_relation(case.id, bad_event)
            .await
            .is_err()
    );

    let good_event = NewRelation {
        from: EntityRef {
            kind: EntityKind::Event,
            value: entry.id.to_string(),
        },
        to: domain,
        relation: RelationKind::RelatedTo,
        note: None,
    };
    fixture
        .service
        .add_relation(case.id, good_event)
        .await
        .expect("event relation");

    let missing_file = NewRelation {
        from: EntityRef {
            kind: EntityKind::File,
            value: "EV-000000000000".into(),
        },
        to: EntityRef {
            kind: EntityKind::Hash,
            value: "ab".repeat(32),
        },
        relation: RelationKind::Contains,
        note: None,
    };
    assert!(
        fixture
            .service
            .add_relation(case.id, missing_file)
            .await
            .is_err()
    );

    fixture
        .service
        .remove_relation(case.id, relation.id, "Dato incorrecto")
        .await
        .expect("remove");
    let detail = fixture.service.get_case(case.id).await.expect("detail");
    assert_eq!(
        detail
            .relations
            .iter()
            .filter(|r| r.removed.is_some())
            .count(),
        1
    );
}

#[tokio::test]
async fn exports_escape_content_and_guard_formulas() {
    let fixture = setup().await;
    let case = fixture
        .service
        .create_case(NewCase {
            name: "<script>alert('x')</script>".into(),
            description: Some("<img src=\"https://tracker.example/p.gif\">".into()),
            ..new_case("tmp")
        })
        .await
        .expect("create");
    fixture
        .service
        .add_manual_evidence(
            case.id,
            manual(
                EvidenceKind::Url,
                "<b>URL</b>",
                Some("https://example.com/a?b=<c>"),
            ),
        )
        .await
        .expect("url");
    fixture
        .service
        .add_manual_evidence(
            case.id,
            NewEvidence {
                kind: EvidenceKind::Note,
                label: "=HYPERLINK(\"x\")".into(),
                value: None,
                origin: None,
                notes: Some("Nota con \"comillas\", comas y saltos\nsegunda línea".into()),
            },
        )
        .await
        .expect("note");

    let detail = fixture.service.get_case(case.id).await.expect("detail");
    let html = export::html_report(&detail, chrono::Utc::now());
    assert!(
        !html.contains("<script>alert"),
        "user script must be escaped"
    );
    assert!(!html.contains("<img src=\"https://tracker"));
    assert!(html.contains("&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;"));
    assert!(!html.contains("src=\"http"), "no remote resources");
    assert!(!html.contains("href=\"http"));
    assert!(html.contains("Content-Security-Policy"));

    let inventory = export::inventory_csv(&detail.evidence);
    assert!(
        inventory.contains("\"'=HYPERLINK(\"\"x\"\")\""),
        "formula guarded: {inventory}"
    );

    let json = export::case_json(&detail, chrono::Utc::now()).expect("json");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid json");
    assert_eq!(parsed["format"], "katia.incidents/1");
    assert_eq!(
        parsed["case"]["identifier"],
        serde_json::Value::String(case.identifier.clone())
    );

    for format in [
        ExportFormat::Json,
        ExportFormat::IndicatorsCsv,
        ExportFormat::TimelineCsv,
        ExportFormat::InventoryCsv,
        ExportFormat::HtmlReport,
    ] {
        let artifact = fixture
            .service
            .export(case.id, format)
            .await
            .expect("artifact");
        assert!(
            artifact
                .file_name
                .starts_with(&format!("katia-{}", case.identifier))
        );
        assert!(!artifact.content.is_empty());
    }
    fixture
        .service
        .record_export(case.id, ExportFormat::Json)
        .await
        .expect("audit export");
}

#[tokio::test]
async fn evidence_links_and_timeline_edits_validate_the_case() {
    let fixture = setup().await;
    let first = fixture
        .service
        .create_case(new_case("Uno"))
        .await
        .expect("first");
    let second = fixture
        .service
        .create_case(new_case("Dos"))
        .await
        .expect("second");
    let evidence = fixture
        .service
        .add_manual_evidence(
            first.id,
            manual(EvidenceKind::Domain, "Dominio", Some("example.org")),
        )
        .await
        .expect("evidence");
    let wrong_case = fixture
        .service
        .add_timeline_entry(
            second.id,
            NewTimelineEntry {
                evidence_id: Some(evidence.id),
                ..timeline("2026-12-03T00:00", "Cruzado")
            },
        )
        .await;
    assert!(
        wrong_case.is_err(),
        "evidence from another case must be rejected"
    );
    assert!(matches!(
        fixture.service.get_case(Uuid::new_v4()).await,
        Err(KatiaError::NotFound(_))
    ));
    let indicators_export = fixture
        .service
        .export(first.id, ExportFormat::IndicatorsCsv)
        .await
        .expect("csv");
    assert!(indicators_export.content.starts_with('\u{feff}'));
    assert!(indicators_export.content.contains("example.org"));
}
