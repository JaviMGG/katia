-- Incident investigation module (katia-incidents). Owned by the incidents agent.
-- Conventions follow 0001_core.sql: UUID text ids, fixed-width UTC timestamps, booleans as 0/1.
-- Evidence, timeline entries and relations are never deleted: removals are soft (removed_at)
-- and every modification is written to incident_change_log, which is append-only.

CREATE TABLE incident_cases (
    id            TEXT PRIMARY KEY NOT NULL,
    identifier    TEXT NOT NULL UNIQUE,              -- generated: INC-YYYYMMDD-XXXXXX
    name          TEXT NOT NULL,
    description   TEXT NOT NULL DEFAULT '',
    opened_on     TEXT NOT NULL,                     -- YYYY-MM-DD
    status        TEXT NOT NULL CHECK (status IN ('open', 'investigating', 'contained', 'resolved', 'closed')),
    priority      TEXT NOT NULL CHECK (priority IN ('low', 'medium', 'high', 'critical')),
    category      TEXT NOT NULL CHECK (category IN (
                      'phishing', 'malware', 'account_compromise', 'data_leak',
                      'fraud', 'intrusion', 'vulnerability_exploitation', 'other')),
    observations  TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);
CREATE INDEX idx_incident_cases_updated ON incident_cases (updated_at);

CREATE TABLE incident_evidence (
    id              TEXT PRIMARY KEY NOT NULL,
    case_id         TEXT NOT NULL REFERENCES incident_cases (id) ON DELETE RESTRICT,
    reference       TEXT NOT NULL UNIQUE,            -- EV-XXXXXXXXXXXX, human readable unique id
    kind            TEXT NOT NULL CHECK (kind IN (
                        'file', 'screenshot', 'hash', 'domain', 'url', 'ip', 'analysis_result', 'note')),
    label           TEXT NOT NULL,
    value           TEXT,                            -- indicator value, or the original file NAME (never a path)
    hash_algorithm  TEXT CHECK (hash_algorithm IS NULL OR hash_algorithm IN ('sha256', 'sha1', 'md5')),
    sha256          TEXT,                            -- files and screenshots, computed at import
    file_size       INTEGER,
    media_type      TEXT,
    vault_file      TEXT,                            -- generated name inside the case vault; NULL when no copy
    origin          TEXT NOT NULL DEFAULT '',
    source_module   TEXT,                            -- tool name for analysis_result
    result_json     TEXT,                            -- serialized AnalysisResult
    verdict         TEXT,
    risk            TEXT,
    notes           TEXT NOT NULL DEFAULT '',
    imported_at     TEXT NOT NULL,
    removed_at      TEXT,
    removal_reason  TEXT,
    CHECK ((kind IN ('file', 'screenshot')) = (sha256 IS NOT NULL))
);
CREATE INDEX idx_incident_evidence_case ON incident_evidence (case_id, imported_at);

-- Integrity fields of an evidence item cannot be changed once imported.
CREATE TRIGGER incident_evidence_integrity_frozen
BEFORE UPDATE OF id, case_id, reference, kind, value, hash_algorithm, sha256, file_size,
                 media_type, vault_file, source_module, result_json, imported_at ON incident_evidence
WHEN OLD.id IS NOT NEW.id
  OR OLD.case_id IS NOT NEW.case_id
  OR OLD.reference IS NOT NEW.reference
  OR OLD.kind IS NOT NEW.kind
  OR OLD.value IS NOT NEW.value
  OR OLD.hash_algorithm IS NOT NEW.hash_algorithm
  OR OLD.sha256 IS NOT NEW.sha256
  OR OLD.file_size IS NOT NEW.file_size
  OR OLD.media_type IS NOT NEW.media_type
  OR OLD.vault_file IS NOT NEW.vault_file
  OR OLD.source_module IS NOT NEW.source_module
  OR OLD.result_json IS NOT NEW.result_json
  OR OLD.imported_at IS NOT NEW.imported_at
BEGIN
    SELECT RAISE(ABORT, 'evidencia inmutable: los campos de integridad no pueden modificarse');
END;

CREATE TABLE incident_timeline (
    id              TEXT PRIMARY KEY NOT NULL,
    case_id         TEXT NOT NULL REFERENCES incident_cases (id) ON DELETE RESTRICT,
    occurred_at     TEXT NOT NULL,                   -- UTC, fixed width
    event           TEXT NOT NULL,
    evidence_id     TEXT REFERENCES incident_evidence (id) ON DELETE RESTRICT,
    author          TEXT NOT NULL,
    source          TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    removed_at      TEXT,
    removal_reason  TEXT
);
CREATE INDEX idx_incident_timeline_case ON incident_timeline (case_id, occurred_at);

CREATE TABLE incident_relations (
    id              TEXT PRIMARY KEY NOT NULL,
    case_id         TEXT NOT NULL REFERENCES incident_cases (id) ON DELETE RESTRICT,
    from_kind       TEXT NOT NULL CHECK (from_kind IN ('domain', 'ip', 'file', 'hash', 'url', 'event', 'case')),
    from_value      TEXT NOT NULL,
    to_kind         TEXT NOT NULL CHECK (to_kind IN ('domain', 'ip', 'file', 'hash', 'url', 'event', 'case')),
    to_value        TEXT NOT NULL,
    relation        TEXT NOT NULL CHECK (relation IN (
                        'related_to', 'resolves_to', 'communicates_with', 'downloaded_from',
                        'contains', 'derived_from', 'same_actor')),
    note            TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL,
    removed_at      TEXT,
    removal_reason  TEXT
);
CREATE INDEX idx_incident_relations_case ON incident_relations (case_id);

-- Append-only modification history of cases, evidence, timeline entries and relations.
CREATE TABLE incident_change_log (
    id           TEXT PRIMARY KEY NOT NULL,
    case_id      TEXT NOT NULL REFERENCES incident_cases (id) ON DELETE RESTRICT,
    entity_kind  TEXT NOT NULL CHECK (entity_kind IN ('case', 'evidence', 'timeline', 'relation')),
    entity_id    TEXT NOT NULL,
    action       TEXT NOT NULL CHECK (action IN ('created', 'updated', 'removed')),
    field        TEXT,
    old_value    TEXT,
    new_value    TEXT,
    actor        TEXT NOT NULL,
    changed_at   TEXT NOT NULL
);
CREATE INDEX idx_incident_change_log_case ON incident_change_log (case_id, changed_at);

CREATE TRIGGER incident_change_log_no_update BEFORE UPDATE ON incident_change_log
BEGIN
    SELECT RAISE(ABORT, 'incident_change_log es append-only: UPDATE no permitido');
END;

CREATE TRIGGER incident_change_log_no_delete BEFORE DELETE ON incident_change_log
BEGIN
    SELECT RAISE(ABORT, 'incident_change_log es append-only: DELETE no permitido');
END;

CREATE TRIGGER incident_evidence_no_delete BEFORE DELETE ON incident_evidence
BEGIN
    SELECT RAISE(ABORT, 'evidencia de incidentes: DELETE no permitido, use la retirada registrada');
END;

CREATE TRIGGER incident_timeline_no_delete BEFORE DELETE ON incident_timeline
BEGIN
    SELECT RAISE(ABORT, 'cronología de incidentes: DELETE no permitido, use la retirada registrada');
END;

CREATE TRIGGER incident_relations_no_delete BEFORE DELETE ON incident_relations
BEGIN
    SELECT RAISE(ABORT, 'relaciones de incidentes: DELETE no permitido, use la retirada registrada');
END;

CREATE TRIGGER incident_cases_no_delete BEFORE DELETE ON incident_cases
BEGIN
    SELECT RAISE(ABORT, 'casos de incidentes: DELETE no permitido');
END;
