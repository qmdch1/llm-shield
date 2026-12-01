-- LLM Shield history schema v1. Portable between SQLite and PostgreSQL:
-- only TEXT / BIGINT / DOUBLE PRECISION, TEXT (UUIDv7) primary keys,
-- timestamps used for range queries are BIGINT unix milliseconds.

CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    seq BIGINT NOT NULL UNIQUE,
    ts TEXT NOT NULL,
    ts_ms BIGINT NOT NULL,
    type TEXT NOT NULL,
    severity TEXT NOT NULL,
    action TEXT NOT NULL,
    stage TEXT NOT NULL,
    method TEXT,
    request_id TEXT,
    peer_ip TEXT,
    forwarded_chain TEXT NOT NULL,
    client_ip TEXT,
    user_id TEXT,
    key_id TEXT,
    user_agent TEXT,
    tls_fingerprint TEXT,
    model TEXT,
    path TEXT,
    score DOUBLE PRECISION,
    rule_id TEXT,
    category TEXT,
    reason_text TEXT,
    summary TEXT,
    block_target TEXT,
    block_level BIGINT,
    block_until TEXT,
    strike_count BIGINT,
    shadow BIGINT NOT NULL,
    body_size BIGINT,
    prompt_tokens BIGINT,
    raw_ref TEXT,
    payload TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts_ms);
CREATE INDEX IF NOT EXISTS idx_events_client_ip ON events (client_ip);
CREATE INDEX IF NOT EXISTS idx_events_peer_ip ON events (peer_ip);
CREATE INDEX IF NOT EXISTS idx_events_key_id ON events (key_id);
CREATE INDEX IF NOT EXISTS idx_events_user_id ON events (user_id);
CREATE INDEX IF NOT EXISTS idx_events_type ON events (type);
CREATE INDEX IF NOT EXISTS idx_events_request_id ON events (request_id);

CREATE TABLE IF NOT EXISTS findings (
    event_id TEXT NOT NULL REFERENCES events (id) ON DELETE CASCADE,
    idx BIGINT NOT NULL,
    detector TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    category TEXT NOT NULL,
    method TEXT NOT NULL,
    score DOUBLE PRECISION NOT NULL,
    stage TEXT NOT NULL,
    evidence TEXT NOT NULL,
    PRIMARY KEY (event_id, idx)
);
CREATE INDEX IF NOT EXISTS idx_findings_rule ON findings (rule_id);
CREATE INDEX IF NOT EXISTS idx_findings_category ON findings (category);

CREATE TABLE IF NOT EXISTS request_log (
    request_id TEXT PRIMARY KEY,
    ts BIGINT NOT NULL,
    key_id TEXT,
    user_id TEXT,
    client_ip TEXT,
    model TEXT,
    path TEXT,
    prompt_tokens BIGINT,
    completion_tokens BIGINT,
    latency_ms BIGINT,
    status BIGINT,
    verdict TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_request_log_ts ON request_log (ts);

CREATE TABLE IF NOT EXISTS notify_targets (
    id TEXT PRIMARY KEY,
    url TEXT NOT NULL,
    secret_enc TEXT,
    min_severity TEXT,
    types TEXT NOT NULL,
    enabled BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    source TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS deliveries (
    id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL REFERENCES events (id) ON DELETE CASCADE,
    target_id TEXT NOT NULL REFERENCES notify_targets (id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    attempts BIGINT NOT NULL,
    next_attempt_at BIGINT NOT NULL,
    last_http_status BIGINT,
    last_error TEXT,
    delivered_at BIGINT,
    created_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_deliveries_due ON deliveries (status, next_attempt_at);
CREATE INDEX IF NOT EXISTS idx_deliveries_event ON deliveries (event_id);

CREATE TABLE IF NOT EXISTS block_history (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    event_id TEXT,
    request_id TEXT,
    action TEXT NOT NULL,
    level BIGINT,
    until TEXT,
    actor TEXT NOT NULL,
    note TEXT,
    ts BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_block_history_target ON block_history (target, ts);
CREATE INDEX IF NOT EXISTS idx_block_history_request ON block_history (request_id);

CREATE TABLE IF NOT EXISTS active_blocks (
    target TEXT PRIMARY KEY,
    level BIGINT NOT NULL,
    until TEXT,
    until_ms BIGINT,
    strike_count BIGINT NOT NULL,
    last_event_id TEXT,
    created_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_access_log (
    id TEXT PRIMARY KEY,
    ts BIGINT NOT NULL,
    admin_id TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    query TEXT,
    status BIGINT
);
CREATE INDEX IF NOT EXISTS idx_admin_access_ts ON admin_access_log (ts);

CREATE TABLE IF NOT EXISTS raw_requests (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL,
    ts BIGINT NOT NULL,
    nonce TEXT NOT NULL,
    ciphertext TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_raw_requests_ts ON raw_requests (ts);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
