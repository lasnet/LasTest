CREATE TABLE socks_proxy_lists (
    list_id TEXT PRIMARY KEY NOT NULL,
    filename TEXT NOT NULL,
    uploaded_by TEXT NOT NULL,
    uploaded_at TEXT NOT NULL,
    total_lines INTEGER NOT NULL,
    valid_count INTEGER NOT NULL,
    invalid_count INTEGER NOT NULL,
    entries TEXT NOT NULL,
    invalid_entries TEXT NOT NULL
);

INSERT INTO socks_proxy_lists (
    list_id, filename, uploaded_by, uploaded_at, total_lines,
    valid_count, invalid_count, entries, invalid_entries
)
SELECT list_id, filename, uploaded_by, uploaded_at, total_lines,
       valid_count, invalid_count, entries, invalid_entries
FROM socks_proxy_list;

DROP TABLE socks_proxy_list;

CREATE TABLE socks_proxy_live_entries (
    list_id TEXT NOT NULL REFERENCES socks_proxy_lists(list_id) ON DELETE CASCADE,
    protocol TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    checked_at TEXT NOT NULL,
    result TEXT NOT NULL,
    PRIMARY KEY (list_id, protocol, host, port)
);

CREATE INDEX idx_socks_proxy_live_address
    ON socks_proxy_live_entries(protocol, host, port);

INSERT INTO socks_proxy_live_entries (list_id, protocol, host, port, checked_at, result)
SELECT lists.list_id, item.value ->> 'type', item.value ->> 'host',
       item.value ->> 'port', item.value ->> 'checked_at', item.value
FROM socks_proxy_lists AS lists
JOIN socks_proxy_checks AS check_run ON check_run.rowid = (
    SELECT rowid FROM socks_proxy_checks
    WHERE list_id = lists.list_id AND status = 'completed'
    ORDER BY started_at DESC, rowid DESC LIMIT 1
)
JOIN json_each(check_run.alive) AS item;
