-- Administration SOCKS5 proxy list upload and health-check results.
-- Applied migrations 0001..0004 are never edited.

CREATE TABLE IF NOT EXISTS socks_proxy_list (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    list_id TEXT NOT NULL,
    filename TEXT NOT NULL,
    uploaded_by TEXT NOT NULL,
    uploaded_at TEXT NOT NULL,
    total_lines INTEGER NOT NULL,
    valid_count INTEGER NOT NULL,
    invalid_count INTEGER NOT NULL,
    entries TEXT NOT NULL DEFAULT '[]',
    invalid_entries TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS socks_proxy_checks (
    id TEXT PRIMARY KEY,
    list_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'cancelled', 'failed', 'interrupted')),
    started_by TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    updated_at TEXT NOT NULL,
    config TEXT NOT NULL DEFAULT '{}',
    total INTEGER NOT NULL DEFAULT 0,
    checked INTEGER NOT NULL DEFAULT 0,
    alive_count INTEGER NOT NULL DEFAULT 0,
    failed_count INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    alive TEXT NOT NULL DEFAULT '[]',
    failed TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_socks_proxy_checks_list
    ON socks_proxy_checks(list_id, started_at DESC);
