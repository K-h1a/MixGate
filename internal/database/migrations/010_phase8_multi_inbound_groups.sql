CREATE TABLE IF NOT EXISTS client_groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    color TEXT NOT NULL DEFAULT '#10b981',
    description TEXT NOT NULL DEFAULT '',
    default_inbound_ids_json TEXT NOT NULL DEFAULT '[]',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS client_inbounds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id INTEGER NOT NULL,
    inbound_id INTEGER NOT NULL,
    uuid TEXT NOT NULL DEFAULT '',
    password TEXT NOT NULL DEFAULT '',
    wg_private_key_enc TEXT NOT NULL DEFAULT '',
    wg_public_key TEXT NOT NULL DEFAULT '',
    wg_ip TEXT NOT NULL DEFAULT '',
    flow TEXT NOT NULL DEFAULT '',
    config_enc TEXT NOT NULL DEFAULT '',
    last_rx_bytes INTEGER NOT NULL DEFAULT 0,
    last_tx_bytes INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(client_id, inbound_id),
    FOREIGN KEY (client_id) REFERENCES clients(id) ON DELETE CASCADE,
    FOREIGN KEY (inbound_id) REFERENCES inbounds(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_client_inbounds_client_id ON client_inbounds(client_id);
CREATE INDEX IF NOT EXISTS idx_client_inbounds_inbound_id ON client_inbounds(inbound_id);
CREATE INDEX IF NOT EXISTS idx_client_inbounds_uuid ON client_inbounds(uuid);

ALTER TABLE clients ADD COLUMN group_id INTEGER NULL REFERENCES client_groups(id) ON DELETE SET NULL;
ALTER TABLE clients ADD COLUMN note TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_clients_group_id ON clients(group_id);

INSERT OR IGNORE INTO client_inbounds (
    client_id, inbound_id, config_enc, last_rx_bytes, last_tx_bytes, enabled, created_at
)
SELECT
    id, inbound_id, config_enc, last_rx_bytes, last_tx_bytes, enabled, created_at
FROM clients
WHERE inbound_id > 0;
