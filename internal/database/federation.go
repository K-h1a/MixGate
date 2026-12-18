package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"mixgate/internal/models"
)

const nodePanelSelectCols = `
	id, name, panel_type, base_url, base_path, public_host, auth_mode, credentials_enc,
	tls_mode, pinned_sha256, permission_level, detected_version, api_generation,
	status, cpu_usage, ram_usage, online_clients, inbound_count, last_error,
	last_seen, enabled, created_at, updated_at
`

func scanNodePanel(scanner interface{ Scan(...any) error }) (*models.NodePanel, error) {
	var p models.NodePanel
	var lastSeen sql.NullString
	var enabledInt int
	var createdRaw, updatedRaw string
	err := scanner.Scan(
		&p.ID, &p.Name, &p.PanelType, &p.BaseURL, &p.BasePath, &p.PublicHost, &p.AuthMode, &p.CredentialsEnc,
		&p.TLSMode, &p.PinnedSHA256, &p.PermissionLevel, &p.DetectedVersion, &p.APIGeneration,
		&p.Status, &p.CPUUsage, &p.RAMUsage, &p.OnlineClients, &p.InboundCount, &p.LastError,
		&lastSeen, &enabledInt, &createdRaw, &updatedRaw,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	p.HasCredentials = p.CredentialsEnc != ""
	p.Enabled = enabledInt == 1
	if lastSeen.Valid && lastSeen.String != "" {
		t := parseSQLiteTime(lastSeen.String)
		p.LastSeen = &t
	}
	p.CreatedAt = parseSQLiteTime(createdRaw)
	p.UpdatedAt = parseSQLiteTime(updatedRaw)
	return &p, nil
}

func (s *Store) EncryptPanelCredentials(creds models.NodePanelCredentials) (string, error) {
	raw, err := json.Marshal(creds)
	if err != nil {
		return "", fmt.Errorf("marshal panel credentials: %w", err)
	}
	return s.enc.Encrypt(string(raw))
}

func (s *Store) DecryptPanelCredentials(enc string) (models.NodePanelCredentials, error) {
	var creds models.NodePanelCredentials
	if enc == "" {
		return creds, nil
	}
	plain, err := s.enc.Decrypt(enc)
	if err != nil {
		return creds, fmt.Errorf("decrypt panel credentials: %w", err)
	}
	if err := json.Unmarshal([]byte(plain), &creds); err != nil {
		return creds, fmt.Errorf("unmarshal panel credentials: %w", err)
	}
	return creds, nil
}

func (s *Store) CreateNodePanel(ctx context.Context, p *models.NodePanel) (int64, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	var lastSeen any
	if p.LastSeen != nil {
		lastSeen = p.LastSeen.UTC().Format(time.RFC3339)
	}
	enabledInt := 0
	if p.Enabled {
		enabledInt = 1
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO node_panels (
			name, panel_type, base_url, base_path, public_host, auth_mode, credentials_enc,
			tls_mode, pinned_sha256, permission_level, detected_version, api_generation,
			status, cpu_usage, ram_usage, online_clients, inbound_count, last_error,
			last_seen, enabled, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		p.Name, p.PanelType, p.BaseURL, p.BasePath, p.PublicHost, p.AuthMode, p.CredentialsEnc,
		p.TLSMode, p.PinnedSHA256, p.PermissionLevel, p.DetectedVersion, p.APIGeneration,
		p.Status, p.CPUUsage, p.RAMUsage, p.OnlineClients, p.InboundCount, p.LastError,
		lastSeen, enabledInt, now, now,
	)
	if err != nil {
		return 0, fmt.Errorf("insert node panel: %w", err)
	}
	return res.LastInsertId()
}

func (s *Store) GetNodePanelByID(ctx context.Context, id int64) (*models.NodePanel, error) {
	row := s.db.QueryRowContext(ctx, "SELECT "+nodePanelSelectCols+" FROM node_panels WHERE id = ?", id)
	return scanNodePanel(row)
}

func (s *Store) ListNodePanels(ctx context.Context) ([]models.NodePanel, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+nodePanelSelectCols+" FROM node_panels ORDER BY id ASC")
	if err != nil {
		return nil, fmt.Errorf("list node panels: %w", err)
	}
	defer rows.Close()

	panels := make([]models.NodePanel, 0)
	for rows.Next() {
		p, err := scanNodePanel(rows)
		if err != nil {
			return nil, fmt.Errorf("scan node panel: %w", err)
		}
		panels = append(panels, *p)
	}
	return panels, rows.Err()
}

func (s *Store) UpdateNodePanel(ctx context.Context, p *models.NodePanel) error {
	now := time.Now().UTC().Format(time.RFC3339)
	enabledInt := 0
	if p.Enabled {
		enabledInt = 1
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE node_panels SET
			name = ?, panel_type = ?, base_url = ?, base_path = ?, public_host = ?,
			auth_mode = ?, credentials_enc = ?, tls_mode = ?, pinned_sha256 = ?,
			permission_level = ?, detected_version = ?, api_generation = ?,
			enabled = ?, updated_at = ?
		WHERE id = ?
	`,
		p.Name, p.PanelType, p.BaseURL, p.BasePath, p.PublicHost,
		p.AuthMode, p.CredentialsEnc, p.TLSMode, p.PinnedSHA256,
		p.PermissionLevel, p.DetectedVersion, p.APIGeneration,
		enabledInt, now, p.ID,
	)
	if err != nil {
		return fmt.Errorf("update node panel: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateNodePanelTelemetry(
	ctx context.Context,
	id int64,
	status string,
	detectedVersion string,
	apiGeneration string,
	cpuUsage float64,
	ramUsage float64,
	onlineClients int,
	inboundCount int,
	lastError string,
) error {
	now := time.Now().UTC().Format(time.RFC3339)
	var lastSeen any
	if status == models.PanelStatusOnline {
		lastSeen = now
	}
	if apiGeneration != "" && detectedVersion != "" {
		_, err := s.db.ExecContext(ctx, `
			UPDATE node_panels SET
				status = ?, detected_version = ?, api_generation = ?,
				cpu_usage = ?, ram_usage = ?, online_clients = ?, inbound_count = ?,
				last_error = ?, last_seen = COALESCE(?, last_seen), updated_at = ?
			WHERE id = ?
		`, status, detectedVersion, apiGeneration, cpuUsage, ramUsage, onlineClients, inboundCount, lastError, lastSeen, now, id)
		return err
	}
	if detectedVersion != "" {
		_, err := s.db.ExecContext(ctx, `
			UPDATE node_panels SET
				status = ?, detected_version = ?,
				cpu_usage = ?, ram_usage = ?, online_clients = ?, inbound_count = ?,
				last_error = ?, last_seen = COALESCE(?, last_seen), updated_at = ?
			WHERE id = ?
		`, status, detectedVersion, cpuUsage, ramUsage, onlineClients, inboundCount, lastError, lastSeen, now, id)
		return err
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE node_panels SET
			status = ?, cpu_usage = ?, ram_usage = ?, online_clients = ?, inbound_count = ?,
			last_error = ?, last_seen = COALESCE(?, last_seen), updated_at = ?
		WHERE id = ?
	`, status, cpuUsage, ramUsage, onlineClients, inboundCount, lastError, lastSeen, now, id)
	return err
}

func (s *Store) DeleteNodePanel(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM node_panels WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete node panel: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func scanFederationKey(scanner interface{ Scan(...any) error }) (*models.FederationKey, error) {
	var k models.FederationKey
	var allowedRaw string
	var enabledInt int
	var lastUsed, expires sql.NullString
	var createdRaw string
	err := scanner.Scan(
		&k.ID, &k.Name, &k.KeyHash, &k.KeyPrefix, &k.PermissionLevel,
		&allowedRaw, &enabledInt, &lastUsed, &expires, &createdRaw,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	k.Enabled = enabledInt == 1
	k.AllowedNodeIDs = []int64{}
	if allowedRaw != "" {
		_ = json.Unmarshal([]byte(allowedRaw), &k.AllowedNodeIDs)
	}
	if lastUsed.Valid && lastUsed.String != "" {
		t := parseSQLiteTime(lastUsed.String)
		k.LastUsedAt = &t
	}
	if expires.Valid && expires.String != "" {
		t := parseSQLiteTime(expires.String)
		k.ExpiresAt = &t
	}
	k.CreatedAt = parseSQLiteTime(createdRaw)
	return &k, nil
}

func (s *Store) CreateFederationKey(ctx context.Context, k *models.FederationKey) (int64, error) {
	allowedBytes, _ := json.Marshal(k.AllowedNodeIDs)
	if len(allowedBytes) == 0 || string(allowedBytes) == "null" {
		allowedBytes = []byte("[]")
	}
	enabledInt := 0
	if k.Enabled {
		enabledInt = 1
	}
	var expiresVal any
	if k.ExpiresAt != nil {
		expiresVal = k.ExpiresAt.UTC().Format(time.RFC3339)
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO federation_keys (
			name, key_hash, key_prefix, permission_level, allowed_node_ids_json, enabled, expires_at
		) VALUES (?, ?, ?, ?, ?, ?, ?)
	`, k.Name, k.KeyHash, k.KeyPrefix, k.PermissionLevel, string(allowedBytes), enabledInt, expiresVal)
	if err != nil {
		return 0, fmt.Errorf("insert federation key: %w", err)
	}
	return res.LastInsertId()
}

func (s *Store) GetFederationKeyByHash(ctx context.Context, hash string) (*models.FederationKey, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, key_hash, key_prefix, permission_level, allowed_node_ids_json, enabled, last_used_at, expires_at, created_at
		FROM federation_keys
		WHERE key_hash = ?
	`, hash)
	return scanFederationKey(row)
}

func (s *Store) GetFederationKeyByID(ctx context.Context, id int64) (*models.FederationKey, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, key_hash, key_prefix, permission_level, allowed_node_ids_json, enabled, last_used_at, expires_at, created_at
		FROM federation_keys
		WHERE id = ?
	`, id)
	return scanFederationKey(row)
}

func (s *Store) ListFederationKeys(ctx context.Context) ([]models.FederationKey, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, key_hash, key_prefix, permission_level, allowed_node_ids_json, enabled, last_used_at, expires_at, created_at
		FROM federation_keys
		ORDER BY id DESC
	`)
	if err != nil {
		return nil, fmt.Errorf("list federation keys: %w", err)
	}
	defer rows.Close()

	keys := make([]models.FederationKey, 0)
	for rows.Next() {
		k, err := scanFederationKey(rows)
		if err != nil {
			return nil, fmt.Errorf("scan federation key: %w", err)
		}
		keys = append(keys, *k)
	}
	return keys, rows.Err()
}

func (s *Store) UpdateFederationKey(ctx context.Context, k *models.FederationKey) error {
	allowedBytes, _ := json.Marshal(k.AllowedNodeIDs)
	if len(allowedBytes) == 0 || string(allowedBytes) == "null" {
		allowedBytes = []byte("[]")
	}
	enabledInt := 0
	if k.Enabled {
		enabledInt = 1
	}
	var expiresVal any
	if k.ExpiresAt != nil {
		expiresVal = k.ExpiresAt.UTC().Format(time.RFC3339)
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE federation_keys SET
			name = ?, permission_level = ?, allowed_node_ids_json = ?, enabled = ?, expires_at = ?
		WHERE id = ?
	`, k.Name, k.PermissionLevel, string(allowedBytes), enabledInt, expiresVal, k.ID)
	if err != nil {
		return fmt.Errorf("update federation key: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) TouchFederationKeyUsed(ctx context.Context, id int64) error {
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.ExecContext(ctx, "UPDATE federation_keys SET last_used_at = ? WHERE id = ?", now, id)
	return err
}

func (s *Store) DeleteFederationKey(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM federation_keys WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete federation key: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CreateRemoteClientBinding(ctx context.Context, b *models.RemoteClientBinding) (int64, error) {
	linksRaw, _ := json.Marshal(b.ShareLinks)
	if len(linksRaw) == 0 || string(linksRaw) == "null" {
		linksRaw = []byte("[]")
	}
	encLinks, err := s.enc.Encrypt(string(linksRaw))
	if err != nil {
		return 0, fmt.Errorf("encrypt share links: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	enabledInt := 0
	if b.Enabled {
		enabledInt = 1
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO remote_client_bindings (
			client_id, node_panel_id, remote_inbound_id, remote_client_id, remote_email,
			share_links_enc, traffic_used_bytes, enabled, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		b.ClientID, b.NodePanelID, b.RemoteInboundID, b.RemoteClientID, b.RemoteEmail,
		encLinks, b.TrafficUsedBytes, enabledInt, now, now,
	)
	if err != nil {
		return 0, fmt.Errorf("insert remote client binding: %w", err)
	}
	return res.LastInsertId()
}

func (s *Store) ListRemoteClientBindingsByClient(ctx context.Context, clientID int64) ([]models.RemoteClientBinding, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT
			b.id, b.client_id, b.node_panel_id, np.name, np.panel_type,
			b.remote_inbound_id, b.remote_client_id, b.remote_email,
			b.share_links_enc, b.traffic_used_bytes, b.enabled, b.created_at, b.updated_at
		FROM remote_client_bindings b
		INNER JOIN node_panels np ON np.id = b.node_panel_id
		WHERE b.client_id = ?
		ORDER BY b.id ASC
	`, clientID)
	if err != nil {
		return nil, fmt.Errorf("list remote client bindings: %w", err)
	}
	defer rows.Close()

	out := make([]models.RemoteClientBinding, 0)
	for rows.Next() {
		var b models.RemoteClientBinding
		var enabledInt int
		var createdRaw, updatedRaw string
		if err := rows.Scan(
			&b.ID, &b.ClientID, &b.NodePanelID, &b.NodePanelName, &b.NodePanelType,
			&b.RemoteInboundID, &b.RemoteClientID, &b.RemoteEmail,
			&b.ShareLinksEnc, &b.TrafficUsedBytes, &enabledInt, &createdRaw, &updatedRaw,
		); err != nil {
			return nil, fmt.Errorf("scan remote client binding: %w", err)
		}
		b.Enabled = enabledInt == 1
		b.CreatedAt = parseSQLiteTime(createdRaw)
		b.UpdatedAt = parseSQLiteTime(updatedRaw)
		b.ShareLinks = []string{}
		if b.ShareLinksEnc != "" {
			if plain, decErr := s.enc.Decrypt(b.ShareLinksEnc); decErr == nil && plain != "" {
				_ = json.Unmarshal([]byte(plain), &b.ShareLinks)
			}
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) DeleteRemoteClientBindingByRemote(ctx context.Context, nodePanelID int64, remoteClientID string) error {
	_, err := s.db.ExecContext(ctx, `
		DELETE FROM remote_client_bindings WHERE node_panel_id = ? AND (remote_client_id = ? OR remote_email = ?)
	`, nodePanelID, remoteClientID, remoteClientID)
	return err
}
