package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"mixgate/internal/models"
)

const inboundHostSelectQuery = `
	SELECT
		h.id, h.inbound_id, i.tag, i.protocol, i.listen_port,
		i.node_id, n.name, n.host,
		h.remark, h.address, h.port, h.security, h.sni, h.http_host,
		h.path, h.fingerprint, h.alpn_json, h.pinned_cert_sha256,
		h.ech_config_list, h.xhttp_extra_json, h.allow_insecure,
		h.enabled, h.sort_order, h.created_at, h.updated_at
	FROM inbound_hosts h
	JOIN inbounds i ON i.id = h.inbound_id
	JOIN nodes n ON n.id = i.node_id
`

func (s *Store) CreateInboundHost(ctx context.Context, host *models.InboundHost) (*models.InboundHost, error) {
	if strings.TrimSpace(host.ID) == "" {
		host.ID = uuid.NewString()
	}
	if host.Security == "" {
		host.Security = "same"
	}
	alpn := host.ALPN
	if alpn == nil {
		alpn = []string{}
	}
	alpnJSON, err := json.Marshal(alpn)
	if err != nil {
		return nil, fmt.Errorf("marshal alpn: %w", err)
	}

	if host.SortOrder == 0 {
		var maxSort int
		_ = s.db.QueryRowContext(ctx, "SELECT COALESCE(MAX(sort_order), -1) + 1 FROM inbound_hosts WHERE inbound_id = ?", host.InboundID).Scan(&maxSort)
		host.SortOrder = maxSort
	}

	now := time.Now().UTC().Format(time.RFC3339)
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO inbound_hosts (
			id, inbound_id, remark, address, port, security, sni, http_host,
			path, fingerprint, alpn_json, pinned_cert_sha256, ech_config_list,
			xhttp_extra_json, allow_insecure, enabled, sort_order, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		host.ID, host.InboundID, host.Remark, host.Address, host.Port, host.Security,
		host.SNI, host.HTTPHost, host.Path, host.Fingerprint, string(alpnJSON),
		host.PinnedCertSHA256, host.ECHConfigList, host.XHTTPExtraJSON,
		boolToInt(host.AllowInsecure), boolToInt(host.Enabled), host.SortOrder,
		now, now,
	)
	if err != nil {
		return nil, fmt.Errorf("insert inbound_host: %w", err)
	}
	return s.GetInboundHostByID(ctx, host.ID)
}

func (s *Store) GetInboundHostByID(ctx context.Context, id string) (*models.InboundHost, error) {
	row := s.db.QueryRowContext(ctx, inboundHostSelectQuery+" WHERE h.id = ?", id)
	return scanInboundHost(row)
}

func (s *Store) ListInboundHosts(ctx context.Context, inboundID int64) ([]models.InboundHost, error) {
	q := inboundHostSelectQuery
	args := []any{}
	if inboundID > 0 {
		q += " WHERE h.inbound_id = ?"
		args = append(args, inboundID)
	}
	q += " ORDER BY h.inbound_id ASC, h.sort_order ASC, h.created_at ASC"

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list inbound hosts: %w", err)
	}
	defer rows.Close()

	out := make([]models.InboundHost, 0)
	for rows.Next() {
		item, err := scanInboundHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *item)
	}
	return out, rows.Err()
}

func (s *Store) ListEnabledInboundHosts(ctx context.Context, inboundID int64) ([]models.InboundHost, error) {
	q := inboundHostSelectQuery + " WHERE h.inbound_id = ? AND h.enabled = 1 ORDER BY h.sort_order ASC, h.created_at ASC"
	rows, err := s.db.QueryContext(ctx, q, inboundID)
	if err != nil {
		return nil, fmt.Errorf("list enabled inbound hosts: %w", err)
	}
	defer rows.Close()

	out := make([]models.InboundHost, 0)
	for rows.Next() {
		item, err := scanInboundHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *item)
	}
	return out, rows.Err()
}

func (s *Store) UpdateInboundHost(ctx context.Context, host *models.InboundHost) error {
	alpn := host.ALPN
	if alpn == nil {
		alpn = []string{}
	}
	alpnJSON, err := json.Marshal(alpn)
	if err != nil {
		return fmt.Errorf("marshal alpn: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx, `
		UPDATE inbound_hosts
		SET inbound_id = ?, remark = ?, address = ?, port = ?, security = ?,
			sni = ?, http_host = ?, path = ?, fingerprint = ?, alpn_json = ?,
			pinned_cert_sha256 = ?, ech_config_list = ?, xhttp_extra_json = ?,
			allow_insecure = ?, enabled = ?, sort_order = ?, updated_at = ?
		WHERE id = ?
	`,
		host.InboundID, host.Remark, host.Address, host.Port, host.Security,
		host.SNI, host.HTTPHost, host.Path, host.Fingerprint, string(alpnJSON),
		host.PinnedCertSHA256, host.ECHConfigList, host.XHTTPExtraJSON,
		boolToInt(host.AllowInsecure), boolToInt(host.Enabled), host.SortOrder,
		now, host.ID,
	)
	if err != nil {
		return fmt.Errorf("update inbound_host: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ToggleInboundHost(ctx context.Context, id string) (bool, error) {
	existing, err := s.GetInboundHostByID(ctx, id)
	if err != nil {
		return false, err
	}
	nextEnabled := !existing.Enabled
	now := time.Now().UTC().Format(time.RFC3339)
	_, err = s.db.ExecContext(ctx, "UPDATE inbound_hosts SET enabled = ?, updated_at = ? WHERE id = ?", boolToInt(nextEnabled), now, id)
	if err != nil {
		return false, fmt.Errorf("toggle inbound_host: %w", err)
	}
	return nextEnabled, nil
}

func (s *Store) DeleteInboundHost(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM inbound_hosts WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete inbound_host: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ReorderInboundHosts(ctx context.Context, inboundID int64, orderedIDs []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin reorder hosts tx: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	for idx, hostID := range orderedIDs {
		if inboundID > 0 {
			_, err = tx.ExecContext(ctx, "UPDATE inbound_hosts SET sort_order = ?, updated_at = ? WHERE id = ? AND inbound_id = ?", idx, now, hostID, inboundID)
		} else {
			_, err = tx.ExecContext(ctx, "UPDATE inbound_hosts SET sort_order = ?, updated_at = ? WHERE id = ?", idx, now, hostID)
		}
		if err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("update host sort_order: %w", err)
		}
	}
	return tx.Commit()
}

func scanInboundHost(scanner rowScanner) (*models.InboundHost, error) {
	var h models.InboundHost
	var alpnRaw string
	var allowInsecureInt, enabledInt int
	var createdRaw, updatedRaw string
	err := scanner.Scan(
		&h.ID, &h.InboundID, &h.InboundTag, &h.InboundProtocol, &h.InboundPort,
		&h.NodeID, &h.NodeName, &h.NodeHost,
		&h.Remark, &h.Address, &h.Port, &h.Security, &h.SNI, &h.HTTPHost,
		&h.Path, &h.Fingerprint, &alpnRaw, &h.PinnedCertSHA256,
		&h.ECHConfigList, &h.XHTTPExtraJSON, &allowInsecureInt,
		&enabledInt, &h.SortOrder, &createdRaw, &updatedRaw,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scan inbound_host: %w", err)
	}
	h.AllowInsecure = allowInsecureInt == 1
	h.Enabled = enabledInt == 1
	h.CreatedAt = parseSQLiteTime(createdRaw)
	h.UpdatedAt = parseSQLiteTime(updatedRaw)
	h.ALPN = []string{}
	if strings.TrimSpace(alpnRaw) != "" {
		_ = json.Unmarshal([]byte(alpnRaw), &h.ALPN)
	}
	if h.ALPN == nil {
		h.ALPN = []string{}
	}
	return &h, nil
}
