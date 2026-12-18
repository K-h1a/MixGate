package database

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"

	"mixgate/internal/crypto"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

type OpenConfig struct {
	Type string
	DSN  string
	Path string
}

type Store struct {
	db     *sql.DB
	enc    *crypto.Encryptor
	engine string
	dsn    string
}

func Open(dbPath string, enc *crypto.Encryptor) (*Store, error) {
	return OpenWithConfig(OpenConfig{
		Type: EngineSQLite,
		Path: dbPath,
	}, enc)
}

func OpenWithConfig(cfg OpenConfig, enc *crypto.Encryptor) (*Store, error) {
	engine := NormalizeEngine(cfg.Type)
	if engine == EnginePostgres {
		dsn := strings.TrimSpace(cfg.DSN)
		if dsn == "" {
			return nil, fmt.Errorf("postgres DB_DSN is required")
		}
		db, err := sql.Open("pgx", dsn)
		if err != nil {
			return nil, fmt.Errorf("open postgres: %w", err)
		}
		db.SetMaxOpenConns(25)
		db.SetMaxIdleConns(5)
		db.SetConnMaxLifetime(30 * time.Minute)

		if err := db.Ping(); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("ping postgres: %w", err)
		}

		store := &Store{db: db, enc: enc, engine: EnginePostgres, dsn: dsn}
		if err := store.migratePostgres(context.Background()); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("run postgres migrations: %w", err)
		}
		_ = store.backfillClientInbounds(context.Background())
		return store, nil
	}

	dbPath := strings.TrimSpace(cfg.Path)
	if dbPath == "" {
		dbPath = strings.TrimSpace(cfg.DSN)
	}
	if dbPath == "" {
		return nil, fmt.Errorf("sqlite database path is required")
	}
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)

	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA synchronous=NORMAL;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply pragma %q: %w", p, err)
		}
	}

	store := &Store{db: db, enc: enc, engine: EngineSQLite, dsn: dbPath}
	if err := store.migrateSQLite(context.Background()); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("run migrations: %w", err)
	}
	_ = store.backfillClientInbounds(context.Background())
	return store, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) DB() *sql.DB {
	return s.db
}

func (s *Store) Encryptor() *crypto.Encryptor {
	return s.enc
}

func (s *Store) Engine() string {
	if s.engine == "" {
		return EngineSQLite
	}
	return s.engine
}

func (s *Store) DSN() string {
	return s.dsn
}

func listMigrationFiles() ([]string, error) {
	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return nil, fmt.Errorf("read migrations directory: %w", err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

func (s *Store) migrateSQLite(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version TEXT PRIMARY KEY,
			applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		);
	`)
	if err != nil {
		return fmt.Errorf("create schema_migrations table: %w", err)
	}

	names, err := listMigrationFiles()
	if err != nil {
		return err
	}

	for _, name := range names {
		var exists int
		err := s.db.QueryRowContext(ctx, "SELECT COUNT(1) FROM schema_migrations WHERE version = ?", name).Scan(&exists)
		if err != nil {
			return fmt.Errorf("check migration %s: %w", name, err)
		}
		if exists > 0 {
			continue
		}

		raw, err := fs.ReadFile(migrationsFS, "migrations/"+name)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", name, err)
		}

		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin migration tx %s: %w", name, err)
		}
		if _, err := tx.ExecContext(ctx, string(raw)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("execute migration %s: %w", name, err)
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations (version) VALUES (?)", name); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration %s: %w", name, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %s: %w", name, err)
		}
	}
	return nil
}

func (s *Store) migratePostgres(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version TEXT PRIMARY KEY,
			applied_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
		);
	`)
	if err != nil {
		return fmt.Errorf("create postgres schema_migrations table: %w", err)
	}

	var appliedCount int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(1) FROM schema_migrations").Scan(&appliedCount); err != nil {
		return fmt.Errorf("count postgres migrations: %w", err)
	}

	names, err := listMigrationFiles()
	if err != nil {
		return err
	}

	if appliedCount == 0 {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin postgres bootstrap tx: %w", err)
		}
		for _, stmt := range SplitSQLStatements(postgresCanonicalSchema) {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("postgres canonical schema stmt failed: %w", err)
			}
		}
		for _, name := range names {
			if name <= "012_v040_tunnel_engines.sql" {
				if _, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations (version) VALUES ($1) ON CONFLICT DO NOTHING", name); err != nil {
					_ = tx.Rollback()
					return fmt.Errorf("record bootstrap migration %s: %w", name, err)
				}
			}
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit postgres bootstrap: %w", err)
		}
	}

	for _, name := range names {
		var exists int
		err := s.db.QueryRowContext(ctx, "SELECT COUNT(1) FROM schema_migrations WHERE version = $1", name).Scan(&exists)
		if err != nil {
			return fmt.Errorf("check postgres migration %s: %w", name, err)
		}
		if exists > 0 {
			continue
		}

		raw, err := fs.ReadFile(migrationsFS, "migrations/"+name)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", name, err)
		}

		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin postgres migration tx %s: %w", name, err)
		}
		for _, stmt := range TranslateDDLToPostgres(string(raw)) {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("execute postgres migration %s: %w", name, err)
			}
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations (version) VALUES ($1)", name); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record postgres migration %s: %w", name, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit postgres migration %s: %w", name, err)
		}
	}
	return nil
}

const postgresCanonicalSchema = `
CREATE TABLE IF NOT EXISTS admins (
    id BIGSERIAL PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('super_admin', 'reseller')),
    custom_path TEXT NOT NULL UNIQUE,
    totp_secret_enc TEXT NOT NULL DEFAULT '',
    totp_enabled INTEGER NOT NULL DEFAULT 0,
    permissions_json TEXT NOT NULL DEFAULT '{}',
    traffic_limit_bytes BIGINT NOT NULL DEFAULT 0,
    traffic_used_bytes BIGINT NOT NULL DEFAULT 0,
    max_clients BIGINT NOT NULL DEFAULT 0,
    expires_at TEXT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
);

CREATE TABLE IF NOT EXISTS nodes (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    host TEXT NOT NULL,
    agent_version TEXT NOT NULL DEFAULT '',
    cert_fingerprint TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'offline',
    cpu_usage DOUBLE PRECISION NOT NULL DEFAULT 0,
    ram_usage DOUBLE PRECISION NOT NULL DEFAULT 0,
    disk_usage DOUBLE PRECISION NOT NULL DEFAULT 0,
    net_rx_rate BIGINT NOT NULL DEFAULT 0,
    net_tx_rate BIGINT NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    last_seen TEXT NULL,
    created_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')),
    node_uuid TEXT NOT NULL DEFAULT '',
    active_clients INTEGER NOT NULL DEFAULT 0,
    error_log_json TEXT NOT NULL DEFAULT '[]',
    node_role TEXT NOT NULL DEFAULT 'node_mix',
    engine_status_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS enrollment_tokens (
    id BIGSERIAL PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    target_type TEXT NOT NULL CHECK (target_type IN ('node_mix', 'mixel')),
    node_name TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
);

CREATE TABLE IF NOT EXISTS node_panels (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    panel_type TEXT NOT NULL CHECK (panel_type IN ('mixgate', '3xui')),
    base_url TEXT NOT NULL,
    base_path TEXT NOT NULL DEFAULT '',
    public_host TEXT NOT NULL DEFAULT '',
    auth_mode TEXT NOT NULL DEFAULT 'bearer_token' CHECK (auth_mode IN ('bearer_token', 'cookie_login', 'federation_key')),
    credentials_enc TEXT NOT NULL DEFAULT '',
    tls_mode TEXT NOT NULL DEFAULT 'verify' CHECK (tls_mode IN ('verify', 'pin', 'skip')),
    pinned_sha256 TEXT NOT NULL DEFAULT '',
    permission_level TEXT NOT NULL DEFAULT 'full_control' CHECK (permission_level IN ('read_only', 'client_management', 'full_control')),
    detected_version TEXT NOT NULL DEFAULT '',
    api_generation TEXT NOT NULL DEFAULT 'auto' CHECK (api_generation IN ('auto', 'v3_modern', 'v2_legacy')),
    status TEXT NOT NULL DEFAULT 'offline' CHECK (status IN ('online', 'offline', 'auth_error')),
    cpu_usage DOUBLE PRECISION NOT NULL DEFAULT 0,
    ram_usage DOUBLE PRECISION NOT NULL DEFAULT 0,
    online_clients INTEGER NOT NULL DEFAULT 0,
    inbound_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    last_seen TEXT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')),
    updated_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
);

CREATE TABLE IF NOT EXISTS inbounds (
    id BIGSERIAL PRIMARY KEY,
    node_id BIGINT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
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
    created_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')),
    UNIQUE(node_id, tag)
);

CREATE TABLE IF NOT EXISTS inbound_hosts (
    id TEXT PRIMARY KEY,
    inbound_id BIGINT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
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
    created_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')),
    updated_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
);

CREATE TABLE IF NOT EXISTS client_groups (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    color TEXT NOT NULL DEFAULT '#10b981',
    description TEXT NOT NULL DEFAULT '',
    default_inbound_ids_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
);

CREATE TABLE IF NOT EXISTS clients (
    id BIGSERIAL PRIMARY KEY,
    admin_id BIGINT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    inbound_id BIGINT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    email_or_name TEXT NOT NULL,
    sub_token TEXT NOT NULL UNIQUE,
    config_enc TEXT NOT NULL DEFAULT '',
    traffic_limit_bytes BIGINT NOT NULL DEFAULT 0,
    traffic_used_bytes BIGINT NOT NULL DEFAULT 0,
    expiry_time TEXT NULL,
    on_hold INTEGER NOT NULL DEFAULT 0,
    on_hold_duration_sec BIGINT NOT NULL DEFAULT 0,
    first_connected_at TEXT NULL,
    max_devices INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    deleted_at TEXT NULL,
    created_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')),
    online INTEGER NOT NULL DEFAULT 0,
    last_handshake TEXT NULL,
    last_rx_bytes BIGINT NOT NULL DEFAULT 0,
    last_tx_bytes BIGINT NOT NULL DEFAULT 0,
    flapping_count INTEGER NOT NULL DEFAULT 0,
    throttled INTEGER NOT NULL DEFAULT 0,
    group_id BIGINT NULL REFERENCES client_groups(id) ON DELETE SET NULL,
    note TEXT NOT NULL DEFAULT '',
    upload_bytes BIGINT NOT NULL DEFAULT 0,
    download_bytes BIGINT NOT NULL DEFAULT 0,
    last_online_at TEXT NULL,
    online_ips_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS client_inbounds (
    id BIGSERIAL PRIMARY KEY,
    client_id BIGINT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    inbound_id BIGINT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    uuid TEXT NOT NULL DEFAULT '',
    password TEXT NOT NULL DEFAULT '',
    wg_private_key_enc TEXT NOT NULL DEFAULT '',
    wg_public_key TEXT NOT NULL DEFAULT '',
    wg_ip TEXT NOT NULL DEFAULT '',
    flow TEXT NOT NULL DEFAULT '',
    config_enc TEXT NOT NULL DEFAULT '',
    last_rx_bytes BIGINT NOT NULL DEFAULT 0,
    last_tx_bytes BIGINT NOT NULL DEFAULT 0,
    upload_bytes BIGINT NOT NULL DEFAULT 0,
    download_bytes BIGINT NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')),
    UNIQUE(client_id, inbound_id)
);

CREATE TABLE IF NOT EXISTS outbounds (
    id BIGSERIAL PRIMARY KEY,
    node_id BIGINT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    tag TEXT NOT NULL,
    protocol TEXT NOT NULL CHECK (protocol IN ('wireguard', 'warp', 'vless', 'vmess')),
    settings_enc TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_ping_ms INTEGER NULL,
    last_tested_at TEXT NULL,
    created_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')),
    updated_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')),
    UNIQUE(node_id, tag)
);

CREATE TABLE IF NOT EXISTS routing_rules (
    id BIGSERIAL PRIMARY KEY,
    node_id BIGINT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    inbound_id BIGINT NOT NULL UNIQUE REFERENCES inbounds(id) ON DELETE CASCADE,
    outbound_id BIGINT NULL REFERENCES outbounds(id) ON DELETE SET NULL,
    use_warp INTEGER NOT NULL DEFAULT 0,
    warp_outbound_id BIGINT NULL REFERENCES outbounds(id) ON DELETE SET NULL,
    warp_mode TEXT NOT NULL DEFAULT 'all' CHECK (warp_mode IN ('all', 'domains_only')),
    warp_domains_json TEXT NOT NULL DEFAULT '[]',
    ip_blacklist_json TEXT NOT NULL DEFAULT '[]',
    ip_whitelist_json TEXT NOT NULL DEFAULT '[]',
    whitelist_mode TEXT NOT NULL DEFAULT 'direct_bypass' CHECK (whitelist_mode IN ('direct_bypass', 'strict_allow_only')),
    block_private_ips INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')),
    updated_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
);

CREATE TABLE IF NOT EXISTS tunnels (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    iran_node_id BIGINT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    foreign_node_id BIGINT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    inbound_id BIGINT NULL REFERENCES inbounds(id) ON DELETE SET NULL,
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
    traffic_limit_bytes BIGINT NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('up', 'degraded', 'down', 'pending')),
    latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
    packet_loss DOUBLE PRECISION NOT NULL DEFAULT 0,
    rx_bytes BIGINT NOT NULL DEFAULT 0,
    tx_bytes BIGINT NOT NULL DEFAULT 0,
    active_conns INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    iran_error TEXT NOT NULL DEFAULT '',
    foreign_error TEXT NOT NULL DEFAULT '',
    last_checked_at TEXT NULL,
    created_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')),
    updated_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value_enc TEXT NOT NULL DEFAULT '',
    is_secret INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,
    admin_id BIGINT NULL REFERENCES admins(id) ON DELETE SET NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT '',
    target_id TEXT NOT NULL DEFAULT '',
    ip_address TEXT NOT NULL DEFAULT '',
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
);

CREATE TABLE IF NOT EXISTS traffic_history (
    id BIGSERIAL PRIMARY KEY,
    node_id BIGINT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    rx_bytes BIGINT NOT NULL DEFAULT 0,
    tx_bytes BIGINT NOT NULL DEFAULT 0,
    online_clients INTEGER NOT NULL DEFAULT 0,
    recorded_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
);

CREATE TABLE IF NOT EXISTS federation_keys (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    key_hash TEXT NOT NULL UNIQUE,
    key_prefix TEXT NOT NULL,
    permission_level TEXT NOT NULL DEFAULT 'read_only' CHECK (permission_level IN ('read_only', 'client_management', 'full_control')),
    allowed_node_ids_json TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_used_at TEXT NULL,
    expires_at TEXT NULL,
    created_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
);

CREATE TABLE IF NOT EXISTS remote_client_bindings (
    id BIGSERIAL PRIMARY KEY,
    client_id BIGINT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    node_panel_id BIGINT NOT NULL REFERENCES node_panels(id) ON DELETE CASCADE,
    remote_inbound_id TEXT NOT NULL DEFAULT '',
    remote_client_id TEXT NOT NULL DEFAULT '',
    remote_email TEXT NOT NULL DEFAULT '',
    share_links_enc TEXT NOT NULL DEFAULT '',
    traffic_used_bytes BIGINT NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')),
    updated_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
);

CREATE TABLE IF NOT EXISTS api_keys (
    id BIGSERIAL PRIMARY KEY,
    admin_id BIGINT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    key_prefix TEXT NOT NULL,
    scopes_json TEXT NOT NULL DEFAULT '["info:read","clients:read"]',
    rate_limit_rpm INTEGER NOT NULL DEFAULT 120,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_used_at TEXT NULL,
    expires_at TEXT NULL,
    created_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
);

CREATE TABLE IF NOT EXISTS webhooks (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    secret_enc TEXT NOT NULL DEFAULT '',
    events_json TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_status_code INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    last_triggered_at TEXT NULL,
    created_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
);

CREATE TABLE IF NOT EXISTS notification_logs (
    id BIGSERIAL PRIMARY KEY,
    channel TEXT NOT NULL CHECK (channel IN ('telegram', 'webhook')),
    event_type TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('sent', 'failed')),
    summary TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
);

CREATE INDEX IF NOT EXISTS idx_traffic_history_recorded_at ON traffic_history(recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_nodes_node_uuid ON nodes(node_uuid);
CREATE INDEX IF NOT EXISTS idx_inbounds_node_port ON inbounds(node_id, listen_port);
CREATE INDEX IF NOT EXISTS idx_inbound_hosts_inbound_sort ON inbound_hosts(inbound_id, sort_order, created_at);
CREATE INDEX IF NOT EXISTS idx_tunnels_iran_node ON tunnels(iran_node_id);
CREATE INDEX IF NOT EXISTS idx_tunnels_foreign_node ON tunnels(foreign_node_id);
CREATE INDEX IF NOT EXISTS idx_tunnels_inbound_id ON tunnels(inbound_id);
CREATE INDEX IF NOT EXISTS idx_tunnels_engine ON tunnels(engine);
CREATE INDEX IF NOT EXISTS idx_node_panels_type ON node_panels(panel_type);
CREATE INDEX IF NOT EXISTS idx_node_panels_enabled ON node_panels(enabled);
CREATE INDEX IF NOT EXISTS idx_federation_keys_hash ON federation_keys(key_hash);
CREATE INDEX IF NOT EXISTS idx_remote_bindings_client_id ON remote_client_bindings(client_id);
CREATE INDEX IF NOT EXISTS idx_remote_bindings_panel_id ON remote_client_bindings(node_panel_id);
CREATE INDEX IF NOT EXISTS idx_api_keys_admin_id ON api_keys(admin_id);
CREATE INDEX IF NOT EXISTS idx_api_keys_key_hash ON api_keys(key_hash);
CREATE INDEX IF NOT EXISTS idx_webhooks_enabled ON webhooks(enabled);
CREATE INDEX IF NOT EXISTS idx_notification_logs_created_at ON notification_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notification_logs_channel ON notification_logs(channel, status);
CREATE INDEX IF NOT EXISTS idx_client_inbounds_client_id ON client_inbounds(client_id);
CREATE INDEX IF NOT EXISTS idx_client_inbounds_inbound_id ON client_inbounds(inbound_id);
CREATE INDEX IF NOT EXISTS idx_client_inbounds_uuid ON client_inbounds(uuid);
CREATE INDEX IF NOT EXISTS idx_clients_group_id ON clients(group_id);
`
