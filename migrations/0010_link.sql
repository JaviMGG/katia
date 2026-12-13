-- Link & QR inspector (owner: link agent). Stores analysis history; never raw images or secrets.
-- `input_text` is the normalized URL, or the file name for QR reads (never the image bytes).
-- `result_json` is the shared AnalysisResult; `details_json` holds the URL view, the redirect
-- chain (sanitized: no credentials, no query strings) or the QR payloads (text only, never opened).

CREATE TABLE link_analysis (
    id               TEXT PRIMARY KEY NOT NULL,
    source_kind      TEXT NOT NULL CHECK (source_kind IN ('url', 'qr')),
    input_text       TEXT NOT NULL,
    host             TEXT,
    verdict          TEXT NOT NULL CHECK (verdict IN ('malicious_confirmed', 'suspicious_heuristic', 'no_known_detections', 'not_analyzed', 'unknown')),
    risk             TEXT NOT NULL CHECK (risk IN ('unknown', 'low', 'medium', 'high', 'critical')),
    remote_checked   INTEGER NOT NULL DEFAULT 0 CHECK (remote_checked IN (0, 1)),
    result_json      TEXT NOT NULL,
    details_json     TEXT NOT NULL,
    created_at       TEXT NOT NULL
);
CREATE INDEX idx_link_analysis_created ON link_analysis (created_at);
