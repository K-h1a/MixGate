PRAGMA defer_foreign_keys = ON;

ALTER TABLE nodes ADD COLUMN node_role TEXT NOT NULL DEFAULT 'node_mix' CHECK (node_role IN ('node_mix', 'mixel'));

CREATE TABLE tunnels_v2 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    iran_node_id INTEGER NOT NULL,
    foreign_node_id INTEGER NOT NULL,
    inbound_id INTEGER NULL,
    mode TEXT NOT NULL CHECK (mode IN ('udp_direct', 'udp_reverse', 'tcp_mux', 'faketcp')),
    protocol TEXT NOT NULL DEFAULT 'udp' CHECK (protocol IN ('udp', 'tcp', 'both')),
    listen_port INTEGER NOT NULL,
    target_port INTEGER NOT NULL,
    transport_port INTEGER NOT NULL DEFAULT 0,
    mtu INTEGER NOT NULL DEFAULT 1280,
    keepalive_sec INTEGER NOT NULL DEFAULT 25,
    psk_enc TEXT NOT NULL DEFAULT '',
    config_enc TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('up', 'degraded', 'down', 'pending')),
    latency_ms REAL NOT NULL DEFAULT 0,
    packet_loss REAL NOT NULL DEFAULT 0,
    rx_bytes INTEGER NOT NULL DEFAULT 0,
    tx_bytes INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    last_checked_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (iran_node_id) REFERENCES nodes(id) ON DELETE CASCADE,
    FOREIGN KEY (foreign_node_id) REFERENCES nodes(id) ON DELETE CASCADE,
    FOREIGN KEY (inbound_id) REFERENCES inbounds(id) ON DELETE SET NULL
);

INSERT INTO tunnels_v2 (
    id, name, iran_node_id, foreign_node_id, mode, listen_port, target_port,
    mtu, config_enc, status, latency_ms, packet_loss, created_at, updated_at
)
SELECT
    id, name, iran_node_id, foreign_node_id, mode, listen_port, target_port,
    mtu, config_enc, status, latency_ms, packet_loss, created_at, created_at
FROM tunnels;

DROP TABLE tunnels;
ALTER TABLE tunnels_v2 RENAME TO tunnels;

CREATE INDEX IF NOT EXISTS idx_nodes_role ON nodes(node_role);
CREATE INDEX IF NOT EXISTS idx_tunnels_iran_node ON tunnels(iran_node_id);
CREATE INDEX IF NOT EXISTS idx_tunnels_foreign_node ON tunnels(foreign_node_id);
CREATE INDEX IF NOT EXISTS idx_tunnels_inbound_id ON tunnels(inbound_id);
