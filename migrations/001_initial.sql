BEGIN;

CREATE TABLE IF NOT EXISTS rule_versions (
    version BIGSERIAL PRIMARY KEY,
    status TEXT NOT NULL CHECK (status IN ('draft', 'published', 'archived')),
    digest TEXT NOT NULL,
    rules_json JSONB NOT NULL,
    actor TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    published_at TIMESTAMPTZ
);

CREATE UNIQUE INDEX IF NOT EXISTS one_published_rule_version
    ON rule_versions ((status))
    WHERE status = 'published';

CREATE TABLE IF NOT EXISTS flow_summaries (
    flow_key TEXT PRIMARY KEY,
    protocol SMALLINT NOT NULL,
    endpoint_a INET NOT NULL,
    port_a INTEGER NOT NULL CHECK (port_a BETWEEN 0 AND 65535),
    endpoint_b INET NOT NULL,
    port_b INTEGER NOT NULL CHECK (port_b BETWEEN 0 AND 65535),
    state TEXT NOT NULL,
    packets_a_to_b BIGINT NOT NULL DEFAULT 0,
    packets_b_to_a BIGINT NOT NULL DEFAULT 0,
    bytes_a_to_b BIGINT NOT NULL DEFAULT 0,
    bytes_b_to_a BIGINT NOT NULL DEFAULT 0,
    first_seen TIMESTAMPTZ NOT NULL,
    last_seen TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS flow_last_seen_idx
    ON flow_summaries (last_seen DESC, flow_key);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    rule_version BIGINT NOT NULL REFERENCES rule_versions(version),
    severity SMALLINT NOT NULL CHECK (severity BETWEEN 1 AND 10),
    action TEXT NOT NULL,
    flow_key TEXT NOT NULL,
    packet_digest TEXT NOT NULL,
    protocol TEXT NOT NULL,
    source_address INET NOT NULL,
    destination_address INET NOT NULL,
    matched_field TEXT NOT NULL,
    explanation TEXT NOT NULL,
    tags_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    observed_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS findings_time_cursor_idx
    ON findings (observed_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS findings_rule_cursor_idx
    ON findings (rule_id, observed_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS evidence_exports (
    id UUID PRIMARY KEY,
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed')),
    filter_json JSONB NOT NULL,
    object_key TEXT,
    sha256 TEXT,
    lease_owner TEXT,
    lease_until TIMESTAMPTZ,
    attempt INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS audit_events (
    sequence BIGSERIAL PRIMARY KEY,
    request_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    object_type TEXT NOT NULL,
    object_id TEXT NOT NULL,
    change_digest TEXT NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

REVOKE UPDATE, DELETE ON audit_events FROM PUBLIC;

COMMIT;

