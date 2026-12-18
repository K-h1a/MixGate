PRAGMA defer_foreign_keys = ON;

CREATE TABLE inbounds_v2 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id INTEGER NOT NULL,
    tag TEXT NOT NULL,
    protocol TEXT NOT NULL CHECK (protocol IN (
        'wireguard', 'amneziawg',
        'vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria2', 'socks5', 'http', 'dokodemo',
        'mtproto',
        'l2tp_ipsec', 'ikev2', 'openvpn'
    )),
    engine TEXT NOT NULL CHECK (engine IN ('kernel_wg', 'xray', 'mtproto', 'classic_vpn')),
    listen_port INTEGER NOT NULL,
    settings_enc TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (node_id) REFERENCES nodes(id) ON DELETE CASCADE,
    UNIQUE(node_id, tag)
);

INSERT INTO inbounds_v2 (id, node_id, tag, protocol, engine, listen_port, settings_enc, enabled, created_at)
SELECT
    id, node_id, tag, protocol,
    CASE
        WHEN engine = 'singbox' THEN 'xray'
        WHEN engine = 'mtg' THEN 'mtproto'
        ELSE engine
    END,
    listen_port, settings_enc, enabled, created_at
FROM inbounds;

DROP TABLE inbounds;
ALTER TABLE inbounds_v2 RENAME TO inbounds;
CREATE INDEX IF NOT EXISTS idx_inbounds_node_port ON inbounds(node_id, listen_port);
