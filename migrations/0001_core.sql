-- KATIA core schema. Owned by the foundation.
-- Conventions:
--   * Identifiers are UUID strings (TEXT).
--   * Timestamps are fixed-width UTC strings: YYYY-MM-DDTHH:MM:SS.mmmZ (lexicographically ordered).
--   * Booleans are INTEGER 0/1.
--   * Never store passwords, API keys or tokens here. `secret_ref` is the NAME of an entry in the OS keyring.
--   * Never store raw samples or file contents. Store hashes, references and metadata.

CREATE TABLE settings (
    key         TEXT PRIMARY KEY NOT NULL,
    value_json  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE provider_configs (
    id          TEXT PRIMARY KEY NOT NULL,
    kind        TEXT NOT NULL,                      -- qwen | openai | ollama | other compatible kinds
    label       TEXT NOT NULL,
    base_url    TEXT,
    model       TEXT,
    enabled     INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    secret_ref  TEXT,                               -- keyring entry name, never the key itself
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE integration_configs (
    id            TEXT PRIMARY KEY NOT NULL,
    kind          TEXT NOT NULL,                    -- e.g. osv, urlhaus, virustotal
    label         TEXT NOT NULL,
    enabled       INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    base_url      TEXT,
    secret_ref    TEXT,                             -- keyring entry name, never the key itself
    settings_json TEXT NOT NULL DEFAULT '{}',
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

CREATE TABLE analysis_jobs (
    id             TEXT PRIMARY KEY NOT NULL,
    tool           TEXT NOT NULL,
    status         TEXT NOT NULL CHECK (status IN ('queued', 'running', 'done', 'failed', 'cancelled')),
    input_summary  TEXT,                            -- non-sensitive description of the input
    created_at     TEXT NOT NULL,
    started_at     TEXT,
    finished_at    TEXT,
    error_code     TEXT,
    result_json    TEXT                             -- serialized AnalysisResult
);
CREATE INDEX idx_analysis_jobs_tool_created ON analysis_jobs (tool, created_at);

CREATE TABLE analysis_findings (
    id             TEXT PRIMARY KEY NOT NULL,
    job_id         TEXT NOT NULL REFERENCES analysis_jobs (id) ON DELETE CASCADE,
    indicator_id   TEXT NOT NULL,
    kind           TEXT NOT NULL,
    title          TEXT NOT NULL,
    detail         TEXT NOT NULL,
    severity       TEXT NOT NULL,
    confidence     TEXT NOT NULL CHECK (confidence IN ('confirmed', 'heuristic', 'ai_interpretation')),
    evidence_json  TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX idx_analysis_findings_job ON analysis_findings (job_id);

CREATE TABLE tool_executions (
    id            TEXT PRIMARY KEY NOT NULL,
    tool          TEXT NOT NULL,
    actor_kind    TEXT NOT NULL CHECK (actor_kind IN ('user', 'system', 'agent')),
    agent_run_id  TEXT,
    job_id        TEXT REFERENCES analysis_jobs (id) ON DELETE SET NULL,
    confirmed     INTEGER NOT NULL DEFAULT 0 CHECK (confirmed IN (0, 1)),
    status        TEXT NOT NULL CHECK (status IN ('running', 'success', 'denied', 'failed', 'cancelled')),
    started_at    TEXT NOT NULL,
    finished_at   TEXT,
    error_code    TEXT
);
CREATE INDEX idx_tool_executions_started ON tool_executions (started_at);

-- Append-only audit log. Enforced by triggers below in addition to the API design.
CREATE TABLE audit_events (
    id            TEXT PRIMARY KEY NOT NULL,
    occurred_at   TEXT NOT NULL,
    actor_kind    TEXT NOT NULL CHECK (actor_kind IN ('user', 'system', 'agent')),
    agent_run_id  TEXT,
    action        TEXT NOT NULL,
    tool          TEXT,
    outcome       TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'failed', 'cancelled')),
    target_kind   TEXT,
    target_ref    TEXT,
    detail        TEXT
);
CREATE INDEX idx_audit_events_occurred ON audit_events (occurred_at);

CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events es append-only: UPDATE no permitido');
END;

CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events es append-only: DELETE no permitido');
END;

CREATE TABLE user_consents (
    id            TEXT PRIMARY KEY NOT NULL,
    consent_key   TEXT NOT NULL,                    -- e.g. external_transmission:urlhaus
    granted       INTEGER NOT NULL CHECK (granted IN (0, 1)),
    recorded_at   TEXT NOT NULL,
    detail        TEXT
);
CREATE INDEX idx_user_consents_key ON user_consents (consent_key, recorded_at);

CREATE TABLE cache_entries (
    namespace   TEXT NOT NULL,
    cache_key   TEXT NOT NULL,
    value_json  TEXT NOT NULL,
    fetched_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    PRIMARY KEY (namespace, cache_key)
);
CREATE INDEX idx_cache_entries_expires ON cache_entries (expires_at);

CREATE TABLE investigation_history (
    id           TEXT PRIMARY KEY NOT NULL,
    tool         TEXT NOT NULL,
    title        TEXT NOT NULL,
    verdict      TEXT,
    risk         TEXT,
    job_id       TEXT REFERENCES analysis_jobs (id) ON DELETE SET NULL,
    result_json  TEXT,
    created_at   TEXT NOT NULL
);
CREATE INDEX idx_investigation_history_created ON investigation_history (created_at);
