-- File Safety Inspector history. Owned by the file agent (katia-file-inspector).
-- Stores hashes, metadata and the serialized inspection. Never stores file contents or the file path.

CREATE TABLE file_analysis (
    id                  TEXT PRIMARY KEY NOT NULL,
    file_name           TEXT NOT NULL,
    size_bytes          INTEGER NOT NULL,
    sha256              TEXT NOT NULL,
    sha1                TEXT NOT NULL,
    md5                 TEXT NOT NULL,
    detected_format     TEXT NOT NULL,
    declared_extension  TEXT,
    format_mismatch     INTEGER NOT NULL DEFAULT 0 CHECK (format_mismatch IN (0, 1)),
    verdict             TEXT NOT NULL CHECK (verdict IN ('malicious_confirmed', 'suspicious_heuristic', 'no_known_detections', 'not_analyzed', 'unknown')),
    risk                TEXT NOT NULL CHECK (risk IN ('unknown', 'low', 'medium', 'high', 'critical')),
    result_json         TEXT NOT NULL,                  -- serialized FileInspection
    created_at          TEXT NOT NULL
);
CREATE INDEX idx_file_analysis_created ON file_analysis (created_at);
CREATE INDEX idx_file_analysis_sha256 ON file_analysis (sha256);
