-- Phishing analyses (crate katia-phishing). Owned by the phishing agent.
-- Never stores the analyzed content: only its SHA-256, its size and the serialized report.
-- Evidence fragments inside report_json are short excerpts (see katia-phishing limits).

CREATE TABLE phishing_analysis (
    id               TEXT PRIMARY KEY NOT NULL,
    input_kind       TEXT NOT NULL CHECK (input_kind IN ('text', 'sms', 'conversation', 'url', 'headers', 'eml')),
    input_sha256     TEXT NOT NULL,
    input_bytes      INTEGER NOT NULL,
    verdict          TEXT NOT NULL CHECK (verdict IN ('malicious_confirmed', 'suspicious_heuristic', 'no_known_detections', 'not_analyzed', 'unknown')),
    risk             TEXT NOT NULL CHECK (risk IN ('unknown', 'low', 'medium', 'high', 'critical')),
    indicator_count  INTEGER NOT NULL DEFAULT 0,
    summary          TEXT NOT NULL,
    report_json      TEXT NOT NULL,
    created_at       TEXT NOT NULL
);
CREATE INDEX idx_phishing_analysis_created ON phishing_analysis (created_at);
