CREATE TABLE IF NOT EXISTS schema_version (
    version INTEGER PRIMARY KEY,
    applied_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    name TEXT NOT NULL,
    labels TEXT NOT NULL DEFAULT '{}',
    value REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_metrics_name_ts ON metrics (name, ts);
CREATE INDEX IF NOT EXISTS idx_metrics_ts ON metrics (ts);

CREATE TABLE IF NOT EXISTS process_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    pid INTEGER NOT NULL,
    name TEXT NOT NULL,
    cpu REAL NOT NULL,
    rss INTEGER NOT NULL,
    threads INTEGER NOT NULL,
    fds INTEGER
);
CREATE INDEX IF NOT EXISTS idx_process_samples_ts ON process_samples (ts);
CREATE INDEX IF NOT EXISTS idx_process_samples_name_ts ON process_samples (name, ts);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    source TEXT NOT NULL,
    level TEXT NOT NULL,
    message TEXT NOT NULL,
    data TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts);

CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    rule TEXT NOT NULL DEFAULT '',
    dedupe_key TEXT NOT NULL DEFAULT '',
    first_seen_at REAL,
    opened_at REAL NOT NULL,
    captured_at REAL,
    resolved_at REAL,
    last_seen_at REAL NOT NULL DEFAULT 0,
    occurrences INTEGER NOT NULL DEFAULT 1,
    eval_count INTEGER NOT NULL DEFAULT 1,
    peak_value REAL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    title TEXT NOT NULL,
    trigger TEXT NOT NULL,
    resolved_reason TEXT,
    manual INTEGER NOT NULL DEFAULT 0,
    bundle_path TEXT
);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents (status);
CREATE INDEX IF NOT EXISTS idx_incidents_rule_dedupe ON incidents (rule, dedupe_key, status);
CREATE INDEX IF NOT EXISTS idx_incidents_opened_at ON incidents (opened_at);

CREATE TABLE IF NOT EXISTS actions (
    id TEXT PRIMARY KEY,
    ts REAL NOT NULL,
    incident_id TEXT,
    plan_id TEXT NOT NULL DEFAULT '',
    step INTEGER NOT NULL DEFAULT 0,
    runbook TEXT NOT NULL,
    action TEXT NOT NULL,
    mode TEXT NOT NULL,
    status TEXT NOT NULL,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    verified INTEGER,
    detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_actions_ts ON actions (ts);
CREATE INDEX IF NOT EXISTS idx_actions_incident_id ON actions (incident_id);
CREATE INDEX IF NOT EXISTS idx_actions_runbook_ts ON actions (runbook, ts);

CREATE TABLE IF NOT EXISTS services (
    name TEXT PRIMARY KEY,
    project TEXT NOT NULL,
    state TEXT NOT NULL,
    last_health_ts REAL,
    restarts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    pid INTEGER,
    create_time REAL,
    managed INTEGER NOT NULL DEFAULT 1,
    last_exit_code INTEGER,
    last_restart_ts REAL,
    updated_at REAL
);

CREATE TABLE IF NOT EXISTS baselines (
    metric TEXT NOT NULL,
    bucket TEXT NOT NULL,
    median REAL NOT NULL,
    mad REAL NOT NULL,
    n INTEGER NOT NULL,
    updated_at REAL NOT NULL,
    values_blob BLOB,
    PRIMARY KEY (metric, bucket)
);

CREATE TABLE IF NOT EXISTS collector_status (
    name TEXT PRIMARY KEY,
    last_ok_ts REAL,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    last_error TEXT
);
