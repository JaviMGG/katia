-- Agents module schema (katia-agents). Owned by the agents module.
-- Conventions follow 0001_core.sql: UUID text ids, fixed-width UTC timestamps, booleans as 0/1.
-- The run log stores metadata only: never the request text (it may contain pasted samples),
-- never tool arguments (only their SHA-256), never raw tool output beyond the final AnalysisResult.

CREATE TABLE agent_runs (
    id                        TEXT PRIMARY KEY NOT NULL,
    status                    TEXT NOT NULL CHECK (status IN (
                                  'running', 'completed', 'cancelled', 'failed',
                                  'iteration_limit', 'timeout', 'budget_exceeded')),
    mode                      TEXT NOT NULL CHECK (mode IN ('tool_calling', 'json_plan')),
    roles_json                TEXT NOT NULL,         -- JSON array of role identifiers
    request_label             TEXT NOT NULL,         -- non-sensitive description, e.g. "512 caracteres"
    request_sha256            TEXT NOT NULL,
    provider_config_id        TEXT,
    model                     TEXT,
    remote_provider           INTEGER NOT NULL DEFAULT 0 CHECK (remote_provider IN (0, 1)),
    granted_permissions_json  TEXT NOT NULL,         -- JSON array of permissions granted to this run
    confirmed_tools_json      TEXT NOT NULL,         -- JSON array of tool names the user confirmed
    iterations                INTEGER NOT NULL DEFAULT 0,
    tokens_used               INTEGER NOT NULL DEFAULT 0,
    error_code                TEXT,
    verdict                   TEXT,
    risk                      TEXT,
    result_json               TEXT,                  -- serialized AnalysisResult of the run
    started_at                TEXT NOT NULL,
    finished_at               TEXT
);
CREATE INDEX idx_agent_runs_started ON agent_runs (started_at);

CREATE TABLE agent_steps (
    id                 TEXT PRIMARY KEY NOT NULL,
    run_id             TEXT NOT NULL REFERENCES agent_runs (id) ON DELETE CASCADE,
    seq                INTEGER NOT NULL,
    depth              INTEGER NOT NULL DEFAULT 0,
    role               TEXT NOT NULL,
    kind               TEXT NOT NULL CHECK (kind IN (
                           'decision', 'tool_call', 'delegation', 'finish', 'error')),
    tool               TEXT,                          -- tool name, truncated to 64 characters
    status             TEXT NOT NULL CHECK (status IN ('ok', 'refused', 'failed', 'cancelled', 'timeout')),
    error_code         TEXT,
    args_sha256        TEXT,                          -- hash of the canonical arguments, never the arguments
    detail             TEXT NOT NULL DEFAULT '',      -- short, non-sensitive text
    tool_execution_id  TEXT REFERENCES tool_executions (id) ON DELETE SET NULL,
    started_at         TEXT NOT NULL,
    finished_at        TEXT NOT NULL,
    UNIQUE (run_id, seq)
);

-- Link between tool executions and the agent run that requested them.
CREATE INDEX idx_tool_executions_agent_run ON tool_executions (agent_run_id);
