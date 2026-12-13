-- Digital exposure check (katia-exposure). Owned by the exposure module.
-- Never store raw emails, passwords or credentials here: only hashes, masked values, results and
-- the NAME of keyring entries (`secret_ref`). Consents are recorded in the core `user_consents` table.

CREATE TABLE exposure_providers (
    id           TEXT PRIMARY KEY NOT NULL,
    kind         TEXT NOT NULL CHECK (kind IN ('hibp', 'generic_http')),
    label        TEXT NOT NULL,
    base_url     TEXT,                              -- only for generic_http (https)
    enabled      INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    config_json  TEXT NOT NULL DEFAULT '{}',        -- non-secret adapter configuration
    secret_ref   TEXT,                              -- keyring entry name, never the key itself
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);

CREATE TABLE exposure_checks (
    id                  TEXT PRIMARY KEY NOT NULL,
    kind                TEXT NOT NULL CHECK (kind IN ('email', 'domain_dns', 'domain_ownership', 'domain_breach')),
    target_ref          TEXT NOT NULL,              -- SHA-256 of the normalized target, never the raw value
    target_display      TEXT NOT NULL,              -- masked email or domain
    provider_id         TEXT REFERENCES exposure_providers (id) ON DELETE SET NULL,
    provider_label      TEXT,
    verdict             TEXT NOT NULL CHECK (verdict IN ('malicious_confirmed', 'suspicious_heuristic', 'no_known_detections', 'not_analyzed', 'unknown')),
    risk                TEXT NOT NULL CHECK (risk IN ('unknown', 'low', 'medium', 'high', 'critical')),
    from_cache          INTEGER NOT NULL DEFAULT 0 CHECK (from_cache IN (0, 1)),
    data_fetched_at     TEXT,                       -- when the provider data was fetched (cached data only)
    indicator_ids_json  TEXT NOT NULL DEFAULT '[]',
    result_json         TEXT NOT NULL,              -- serialized AnalysisResult
    created_at          TEXT NOT NULL
);
CREATE INDEX idx_exposure_checks_target ON exposure_checks (target_ref, kind, created_at);
CREATE INDEX idx_exposure_checks_created ON exposure_checks (created_at);

CREATE TABLE exposure_alerts (
    id                  TEXT PRIMARY KEY NOT NULL,
    check_id            TEXT NOT NULL REFERENCES exposure_checks (id) ON DELETE CASCADE,
    previous_check_id   TEXT NOT NULL REFERENCES exposure_checks (id) ON DELETE CASCADE,
    target_display      TEXT NOT NULL,
    new_items_json      TEXT NOT NULL,              -- [{id, title}] present now and absent before
    acknowledged        INTEGER NOT NULL DEFAULT 0 CHECK (acknowledged IN (0, 1)),
    created_at          TEXT NOT NULL
);
CREATE INDEX idx_exposure_alerts_created ON exposure_alerts (acknowledged, created_at);

-- Domain ownership proof: the user must publish `token` in a DNS TXT record before
-- ownership-restricted checks run.
CREATE TABLE exposure_domain_verifications (
    domain        TEXT PRIMARY KEY NOT NULL,
    token         TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('pending', 'verified')),
    created_at    TEXT NOT NULL,
    expires_at    TEXT NOT NULL,                    -- challenge expiry (pending) or validity end (verified)
    verified_at   TEXT
);
