-- AI module schema. Owned by the ai module (provider_configs lives in 0001_core.sql).
-- Metadata only: prompts, questions, attachments and model responses are NOT stored.
-- Conventions follow 0001_core.sql (UUID text ids, UTC timestamps as text, booleans as 0/1).

CREATE TABLE ai_conversations (
    id                  TEXT PRIMARY KEY NOT NULL,
    provider_config_id  TEXT REFERENCES provider_configs (id) ON DELETE SET NULL,
    model               TEXT NOT NULL,
    message_count       INTEGER NOT NULL DEFAULT 0 CHECK (message_count >= 0),
    attachment_count    INTEGER NOT NULL DEFAULT 0 CHECK (attachment_count >= 0),
    started_at          TEXT NOT NULL,
    last_activity_at    TEXT NOT NULL
);
CREATE INDEX idx_ai_conversations_activity ON ai_conversations (last_activity_at);

CREATE TABLE ai_usage (
    id                  TEXT PRIMARY KEY NOT NULL,
    occurred_at         TEXT NOT NULL,
    conversation_id     TEXT REFERENCES ai_conversations (id) ON DELETE SET NULL,
    provider_config_id  TEXT REFERENCES provider_configs (id) ON DELETE SET NULL,
    provider_kind       TEXT NOT NULL,
    model               TEXT NOT NULL,
    operation           TEXT NOT NULL CHECK (operation IN ('chat', 'stream', 'test')),
    outcome             TEXT NOT NULL CHECK (outcome IN ('success', 'failed', 'cancelled', 'timeout')),
    remote              INTEGER NOT NULL CHECK (remote IN (0, 1)),
    input_tokens        INTEGER CHECK (input_tokens IS NULL OR input_tokens >= 0),
    output_tokens       INTEGER CHECK (output_tokens IS NULL OR output_tokens >= 0),
    total_tokens        INTEGER NOT NULL DEFAULT 0 CHECK (total_tokens >= 0)
);
CREATE INDEX idx_ai_usage_conversation ON ai_usage (conversation_id);
CREATE INDEX idx_ai_usage_occurred ON ai_usage (occurred_at);
