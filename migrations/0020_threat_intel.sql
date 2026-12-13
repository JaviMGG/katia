-- Threat intelligence and integrations. Owned by the threat agent (katia-threat-intel, katia-integrations).
-- Conventions follow 0001_core.sql: UUID text ids, fixed-width UTC timestamps, booleans as 0/1.
-- Never store API keys here: `secret_ref` is the NAME of an entry in the OS keyring.

-- One row per configured source. Built-in sources are created on first configuration.
CREATE TABLE intelligence_sources (
    id               TEXT PRIMARY KEY NOT NULL,      -- stable source id: urlhaus, local_feed, generic_http
    enabled          INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    base_url         TEXT,                           -- generic_http: URL template containing {value}
    secret_ref       TEXT,                           -- keyring entry name, never the key itself
    settings_json    TEXT NOT NULL DEFAULT '{}',     -- generic_http: auth_header, listed_pointer
    last_sync_at     TEXT,                           -- last successful query or connection test
    last_error_code  TEXT,                           -- stable error code of the last failure, cleared on success
    updated_at       TEXT NOT NULL
);

-- Indicators imported from local CSV/JSON feeds. Replaced per feed on each import.
CREATE TABLE local_feed_entries (
    id           TEXT PRIMARY KEY NOT NULL,
    feed_name    TEXT NOT NULL,
    kind         TEXT NOT NULL CHECK (kind IN ('ipv4', 'ipv6', 'domain', 'url', 'sha256', 'sha1', 'md5')),
    value        TEXT NOT NULL,
    label        TEXT,
    imported_at  TEXT NOT NULL,
    UNIQUE (feed_name, kind, value)
);
CREATE INDEX idx_local_feed_kind_value ON local_feed_entries (kind, value);

-- Indicators the user has looked at or classified. `classification` is a manual label,
-- never a detection result.
CREATE TABLE threat_indicators (
    id               TEXT PRIMARY KEY NOT NULL,
    kind             TEXT NOT NULL CHECK (kind IN ('ipv4', 'ipv6', 'domain', 'url', 'sha256', 'sha1', 'md5')),
    value            TEXT NOT NULL,
    classification   TEXT NOT NULL DEFAULT 'unclassified'
                     CHECK (classification IN ('unclassified', 'benign', 'suspicious', 'malicious')),
    last_lookup_at   TEXT,
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    UNIQUE (kind, value)
);

CREATE TABLE investigation_notes (
    id            TEXT PRIMARY KEY NOT NULL,
    indicator_id  TEXT NOT NULL REFERENCES threat_indicators (id) ON DELETE CASCADE,
    body          TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 10000),
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);
CREATE INDEX idx_investigation_notes_indicator ON investigation_notes (indicator_id, created_at);

CREATE TABLE indicator_relations (
    id               TEXT PRIMARY KEY NOT NULL,
    source_id        TEXT NOT NULL REFERENCES threat_indicators (id) ON DELETE CASCADE,
    target_id        TEXT NOT NULL REFERENCES threat_indicators (id) ON DELETE CASCADE,
    relation_kind    TEXT NOT NULL CHECK (relation_kind IN ('resolves_to', 'contains', 'communicates_with', 'related_to')),
    note             TEXT,
    created_at       TEXT NOT NULL,
    CHECK (source_id <> target_id),
    UNIQUE (source_id, target_id, relation_kind)
);
CREATE INDEX idx_indicator_relations_target ON indicator_relations (target_id);
