CREATE TABLE IF NOT EXISTS inbound_hosts (
    id TEXT PRIMARY KEY,
    inbound_id INTEGER NOT NULL,
    remark TEXT NOT NULL DEFAULT '',
    address TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 0,
    security TEXT NOT NULL DEFAULT 'same' CHECK (security IN ('same', 'tls', 'none')),
    sni TEXT NOT NULL DEFAULT '',
    http_host TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL DEFAULT '',
    fingerprint TEXT NOT NULL DEFAULT '',
    alpn_json TEXT NOT NULL DEFAULT '[]',
    pinned_cert_sha256 TEXT NOT NULL DEFAULT '',
    ech_config_list TEXT NOT NULL DEFAULT '',
    xhttp_extra_json TEXT NOT NULL DEFAULT '',
    allow_insecure INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (inbound_id) REFERENCES inbounds(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_inbound_hosts_inbound_sort ON inbound_hosts(inbound_id, sort_order, created_at);
