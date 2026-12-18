PRAGMA defer_foreign_keys = ON;

CREATE TABLE tunnels_v4 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    iran_node_id INTEGER NOT NULL,
    foreign_node_id INTEGER NOT NULL,
    inbound_id INTEGER NULL,
    engine TEXT NOT NULL DEFAULT 'native' CHECK (engine IN ('native', 'backhaul', 'rathole', 'gost')),
    mode TEXT NOT NULL CHECK (mode IN (
        'tcp', 'tcpmux', 'ws', 'wss', 'wsmux', 'wssmux', 'stealth',
        'udp', 'udp_kcp', 'udp_quic', 'icmp', 'direct',
        'udp_direct', 'udp_reverse', 'tcp_mux', 'faketcp',
        'noise', 'tls', 'websocket',
        'relay+tcp', 'relay+tls', 'relay+ws', 'relay+wss', 'relay+mwss',
        'relay+kcp', 'relay+quic', 'relay+grpc', 'relay+h2'
    )),
    protocol TEXT NOT NULL DEFAULT 'tcp' CHECK (protocol IN ('udp', 'tcp', 'both')),
    listen_port INTEGER NOT NULL,
    target_port INTEGER NOT NULL,
    transport_port INTEGER NOT NULL DEFAULT 0,
    mtu INTEGER NOT NULL DEFAULT 1280,
    keepalive_sec INTEGER NOT NULL DEFAULT 25,
    psk_enc TEXT NOT NULL DEFAULT '',
    config_enc TEXT NOT NULL DEFAULT '',
    traffic_limit_bytes INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('up', 'degraded', 'down', 'pending')),
    latency_ms REAL NOT NULL DEFAULT 0,
    packet_loss REAL NOT NULL DEFAULT 0,
    rx_bytes INTEGER NOT NULL DEFAULT 0,
    tx_bytes INTEGER NOT NULL DEFAULT 0,
    active_conns INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    iran_error TEXT NOT NULL DEFAULT '',
    foreign_error TEXT NOT NULL DEFAULT '',
    last_checked_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (iran_node_id) REFERENCES nodes(id) ON DELETE CASCADE,
    FOREIGN KEY (foreign_node_id) REFERENCES nodes(id) ON DELETE CASCADE,
    FOREIGN KEY (inbound_id) REFERENCES inbounds(id) ON DELETE SET NULL
);

INSERT INTO tunnels_v4 (
    id, name, iran_node_id, foreign_node_id, inbound_id,
    engine, mode, protocol, listen_port, target_port, transport_port,
    mtu, keepalive_sec, psk_enc, config_enc, traffic_limit_bytes,
    enabled, status, latency_ms, packet_loss, rx_bytes, tx_bytes,
    active_conns, last_error, iran_error, foreign_error, last_checked_at,
    created_at, updated_at
)
SELECT
    id, name, iran_node_id, foreign_node_id, inbound_id,
    'native', mode, protocol, listen_port, target_port, transport_port,
    mtu, keepalive_sec, psk_enc, config_enc, 0,
    enabled, status, latency_ms, packet_loss, rx_bytes, tx_bytes,
    0, last_error, '', '', last_checked_at,
    created_at, updated_at
FROM tunnels;

DROP TABLE tunnels;
ALTER TABLE tunnels_v4 RENAME TO tunnels;

CREATE INDEX IF NOT EXISTS idx_tunnels_iran_node ON tunnels(iran_node_id);
CREATE INDEX IF NOT EXISTS idx_tunnels_foreign_node ON tunnels(foreign_node_id);
CREATE INDEX IF NOT EXISTS idx_tunnels_inbound_id ON tunnels(inbound_id);
CREATE INDEX IF NOT EXISTS idx_tunnels_engine ON tunnels(engine);
