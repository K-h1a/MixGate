PRAGMA defer_foreign_keys = ON;

CREATE TABLE node_panels_v2 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    panel_type TEXT NOT NULL CHECK (panel_type IN ('mixgate', '3xui')),
    base_url TEXT NOT NULL,
    base_path TEXT NOT NULL DEFAULT '',
    public_host TEXT NOT NULL DEFAULT '',
    auth_mode TEXT NOT NULL DEFAULT 'bearer_token' CHECK (auth_mode IN ('bearer_token', 'cookie_login', 'federation_key')),
    credentials_enc TEXT NOT NULL DEFAULT '',
    tls_mode TEXT NOT NULL DEFAULT 'verify' CHECK (tls_mode IN ('verify', 'pin', 'skip')),
    pinned_sha256 TEXT NOT NULL DEFAULT '',
    permission_level TEXT NOT NULL DEFAULT 'read_only' CHECK (permission_level IN ('read_only', 'client_management', 'full_control')),
    detected_version TEXT NOT NULL DEFAULT '',
    api_generation TEXT NOT NULL DEFAULT 'auto' CHECK (api_generation IN ('auto', 'v3_modern', 'v2_legacy')),
    status TEXT NOT NULL DEFAULT 'offline' CHECK (status IN ('online', 'offline', 'auth_error')),
    cpu_usage REAL NOT NULL DEFAULT 0,
    ram_usage REAL NOT NULL DEFAULT 0,
    online_clients INTEGER NOT NULL DEFAULT 0,
    inbound_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    last_seen DATETIME NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO node_panels_v2 (
    id, name, panel_type, base_url, base_path, auth_mode, credentials_enc, tls_mode, status, last_seen, created_at, updated_at
)
SELECT
    id,
    name,
    panel_type,
    base_url,
    base_path,
    CASE
        WHEN auth_mode = 'cookie_login' THEN 'cookie_login'
        WHEN auth_mode = 'federation_key' THEN 'federation_key'
        WHEN panel_type = 'mixgate' THEN 'federation_key'
        ELSE 'bearer_token'
    END,
    credentials_enc,
    CASE
        WHEN tls_mode IN ('verify', 'pin', 'skip') THEN tls_mode
        ELSE 'verify'
    END,
    CASE
        WHEN status IN ('online', 'offline', 'auth_error') THEN status
        ELSE 'offline'
    END,
    last_seen,
    created_at,
    created_at
FROM node_panels;

DROP TABLE node_panels;
ALTER TABLE node_panels_v2 RENAME TO node_panels;

CREATE TABLE IF NOT EXISTS federation_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    key_hash TEXT NOT NULL UNIQUE,
    key_prefix TEXT NOT NULL,
    permission_level TEXT NOT NULL DEFAULT 'read_only' CHECK (permission_level IN ('read_only', 'client_management', 'full_control')),
    allowed_node_ids_json TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_used_at DATETIME NULL,
    expires_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS remote_client_bindings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id INTEGER NOT NULL,
    node_panel_id INTEGER NOT NULL,
    remote_inbound_id TEXT NOT NULL DEFAULT '',
    remote_client_id TEXT NOT NULL DEFAULT '',
    remote_email TEXT NOT NULL DEFAULT '',
    share_links_enc TEXT NOT NULL DEFAULT '',
    traffic_used_bytes INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (client_id) REFERENCES clients(id) ON DELETE CASCADE,
    FOREIGN KEY (node_panel_id) REFERENCES node_panels(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_node_panels_type ON node_panels(panel_type);
CREATE INDEX IF NOT EXISTS idx_node_panels_enabled ON node_panels(enabled);
CREATE INDEX IF NOT EXISTS idx_federation_keys_hash ON federation_keys(key_hash);
CREATE INDEX IF NOT EXISTS idx_remote_bindings_client_id ON remote_client_bindings(client_id);
CREATE INDEX IF NOT EXISTS idx_remote_bindings_panel_id ON remote_client_bindings(node_panel_id);
