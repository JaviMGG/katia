-- Privacy inspector (katia-privacy). Owned by the privacy module.
-- Stores masked results and hashes only: never raw metadata values, paths or file contents.

CREATE TABLE privacy_analysis (
    id              TEXT PRIMARY KEY NOT NULL,
    file_name       TEXT NOT NULL,                  -- display name only, never a path
    file_sha256     TEXT NOT NULL,
    size_bytes      INTEGER NOT NULL CHECK (size_bytes >= 0),
    format          TEXT NOT NULL,
    verdict         TEXT NOT NULL CHECK (verdict IN ('malicious_confirmed', 'suspicious_heuristic', 'no_known_detections', 'not_analyzed', 'unknown')),
    risk            TEXT NOT NULL CHECK (risk IN ('unknown', 'low', 'medium', 'high', 'critical')),
    findings_count  INTEGER NOT NULL DEFAULT 0 CHECK (findings_count >= 0),
    gps_present     INTEGER NOT NULL DEFAULT 0 CHECK (gps_present IN (0, 1)),
    result_json     TEXT NOT NULL,                  -- AnalysisResult with masked values only
    created_at      TEXT NOT NULL
);
CREATE INDEX idx_privacy_analysis_created ON privacy_analysis (created_at);

CREATE TABLE privacy_clean_exports (
    id                 TEXT PRIMARY KEY NOT NULL,
    original_sha256    TEXT NOT NULL,
    copy_sha256        TEXT NOT NULL,
    copy_file_name     TEXT NOT NULL,               -- display name only, never a path
    original_size      INTEGER NOT NULL CHECK (original_size >= 0),
    copy_size          INTEGER NOT NULL CHECK (copy_size >= 0),
    removed_count      INTEGER NOT NULL CHECK (removed_count >= 0),
    original_findings  INTEGER NOT NULL CHECK (original_findings >= 0),
    copy_findings      INTEGER NOT NULL CHECK (copy_findings >= 0),
    created_at         TEXT NOT NULL
);
CREATE INDEX idx_privacy_clean_exports_created ON privacy_clean_exports (created_at);
