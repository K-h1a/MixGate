PRAGMA defer_foreign_keys = ON;

CREATE TABLE outbounds_v2 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id INTEGER NOT NULL,
    tag TEXT NOT NULL,
    protocol TEXT NOT NULL CHECK (protocol IN ('wireguard', 'warp', 'vless', 'vmess')),
    settings_enc TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_ping_ms INTEGER NULL,
    last_tested_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (node_id) REFERENCES nodes(id) ON DELETE CASCADE,
    UNIQUE(node_id, tag)
);

INSERT INTO outbounds_v2 (id, node_id, tag, protocol, settings_enc, enabled, created_at, updated_at)
SELECT id, node_id, tag, protocol, settings_enc, 1, created_at, created_at
FROM outbounds;

DROP TABLE outbounds;
ALTER TABLE outbounds_v2 RENAME TO outbounds;

CREATE TABLE routing_rules_v2 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id INTEGER NOT NULL,
    inbound_id INTEGER NOT NULL UNIQUE,
    outbound_id INTEGER NULL,
    use_warp INTEGER NOT NULL DEFAULT 0,
    warp_outbound_id INTEGER NULL,
    warp_mode TEXT NOT NULL DEFAULT 'all' CHECK (warp_mode IN ('all', 'domains_only')),
    warp_domains_json TEXT NOT NULL DEFAULT '[]',
    ip_blacklist_json TEXT NOT NULL DEFAULT '[]',
    ip_whitelist_json TEXT NOT NULL DEFAULT '[]',
    whitelist_mode TEXT NOT NULL DEFAULT 'direct_bypass' CHECK (whitelist_mode IN ('strict_allow_only', 'direct_bypass')),
    block_private_ips INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (node_id) REFERENCES nodes(id) ON DELETE CASCADE,
    FOREIGN KEY (inbound_id) REFERENCES inbounds(id) ON DELETE CASCADE,
    FOREIGN KEY (outbound_id) REFERENCES outbounds(id) ON DELETE SET NULL,
    FOREIGN KEY (warp_outbound_id) REFERENCES outbounds(id) ON DELETE SET NULL
);

INSERT OR IGNORE INTO routing_rules_v2 (
    id, node_id, inbound_id, outbound_id, use_warp,
    ip_whitelist_json, ip_blacklist_json, enabled, created_at, updated_at
)
SELECT
    id, node_id, inbound_id, outbound_id, use_warp,
    ip_whitelist_json, ip_blacklist_json, enabled, created_at, created_at
FROM routing_rules;

DROP TABLE routing_rules;
ALTER TABLE routing_rules_v2 RENAME TO routing_rules;

CREATE INDEX IF NOT EXISTS idx_outbounds_node_protocol ON outbounds(node_id, protocol);
CREATE INDEX IF NOT EXISTS idx_routing_rules_node_id ON routing_rules(node_id);
CREATE INDEX IF NOT EXISTS idx_routing_rules_inbound_id ON routing_rules(inbound_id);
