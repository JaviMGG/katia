-- Web Security Auditor. Owned by the web module (katia-web-audit).
-- Conventions follow 0001_core.sql: UUID text ids, fixed-width UTC timestamps, no secrets.

-- Domains the user has confirmed they control or are authorized to audit.
-- `domain` is unique: re-confirming a revoked domain reactivates it with a new timestamp.
CREATE TABLE authorized_domains (
    id                    TEXT PRIMARY KEY NOT NULL,
    domain                TEXT NOT NULL UNIQUE,
    confirmed_at          TEXT NOT NULL,
    confirmation_version  TEXT NOT NULL,
    revoked_at            TEXT
);

-- One row per completed audit. `result_json` holds the full WebAuditReport (checks and evidence).
CREATE TABLE website_audits (
    id           TEXT PRIMARY KEY NOT NULL,
    domain       TEXT NOT NULL,
    verdict      TEXT NOT NULL,
    risk         TEXT NOT NULL,
    result_json  TEXT NOT NULL,
    checked_at   TEXT NOT NULL,
    created_at   TEXT NOT NULL
);
CREATE INDEX idx_website_audits_domain_checked ON website_audits (domain, checked_at);
CREATE INDEX idx_website_audits_checked ON website_audits (checked_at);
