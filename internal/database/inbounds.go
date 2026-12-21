package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"mixgate/internal/models"
)

func EngineForProtocol(protocol string) (string, error) {
	switch protocol {
	case "wireguard", "amneziawg":
		return "kernel_wg", nil
	case "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "socks5", "http", "dokodemo":
		return "xray", nil
	case "mtproto":
		return "mtproto", nil
	case "l2tp_ipsec", "ikev2", "openvpn":
		return "classic_vpn", nil
	default:
		return "", fmt.Errorf("unsupported protocol: %s", protocol)
	}
}

func (s *Store) CheckPortConflict(ctx context.Context, nodeID int64, listenPort int, excludeInboundID int64) (bool, error) {
	var count int
	err := s.queryRow(ctx, `
		SELECT COUNT(1) FROM inbounds
		WHERE node_id = ? AND listen_port = ? AND id != ?
	`, nodeID, listenPort, excludeInboundID).Scan(&count)
	return count > 0, err
}

func (s *Store) CreateInbound(ctx context.Context, inb *models.Inbound) (int64, error) {
	encSettings, err := s.enc.Encrypt(inb.SettingsJSON)
	if err != nil {
		return 0, fmt.Errorf("encrypt inbound settings: %w", err)
	}
	id, err := s.insertID(ctx, `
		INSERT INTO inbounds (node_id, tag, protocol, engine, listen_port, settings_enc, accept_proxy_protocol, enabled)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, inb.NodeID, inb.Tag, inb.Protocol, inb.Engine, inb.ListenPort, encSettings, boolToInt(inb.AcceptProxyProtocol), boolToInt(inb.Enabled))
	if err != nil {
		return 0, fmt.Errorf("insert inbound: %w", err)
	}
	return id, nil
}

func (s *Store) GetInboundByID(ctx context.Context, id int64) (*models.Inbound, error) {
	row := s.queryRow(ctx, inboundSelectQuery+" WHERE i.id = ?", id)
	return s.scanInbound(row)
}

func (s *Store) ListInbounds(ctx context.Context, nodeID int64) ([]models.Inbound, error) {
	q := inboundSelectQuery
	args := []any{}
	if nodeID > 0 {
		q += " WHERE i.node_id = ?"
		args = append(args, nodeID)
	}
	q += " ORDER BY i.created_at ASC, i.id ASC"

	rows, err := s.query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list inbounds: %w", err)
	}
	defer rows.Close()

	list := make([]models.Inbound, 0)
	for rows.Next() {
		item, err := s.scanInbound(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *item)
	}
	return list, rows.Err()
}

func (s *Store) UpdateInbound(ctx context.Context, inb *models.Inbound) error {
	encSettings, err := s.enc.Encrypt(inb.SettingsJSON)
	if err != nil {
		return fmt.Errorf("encrypt inbound settings: %w", err)
	}
	res, err := s.exec(ctx, `
		UPDATE inbounds
		SET tag = ?, protocol = ?, engine = ?, listen_port = ?, settings_enc = ?, accept_proxy_protocol = ?, enabled = ?
		WHERE id = ?
	`, inb.Tag, inb.Protocol, inb.Engine, inb.ListenPort, encSettings, boolToInt(inb.AcceptProxyProtocol), boolToInt(inb.Enabled), inb.ID)
	if err != nil {
		return fmt.Errorf("update inbound: %w", err)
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

func (s *Store) DeleteInbound(ctx context.Context, id int64) error {
	res, err := s.exec(ctx, "DELETE FROM inbounds WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete inbound: %w", err)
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

const inboundSelectQuery = `
	SELECT
		i.id, i.node_id, n.name, n.host, i.tag, i.protocol, i.engine,
		i.listen_port, i.settings_enc, i.accept_proxy_protocol, i.enabled, i.created_at,
		(SELECT COUNT(DISTINCT c.id) FROM clients c LEFT JOIN client_inbounds ci ON ci.client_id = c.id WHERE (c.inbound_id = i.id OR ci.inbound_id = i.id) AND c.deleted_at IS NULL) AS client_count
	FROM inbounds i
	JOIN nodes n ON n.id = i.node_id
`

func (s *Store) scanInbound(scanner rowScanner) (*models.Inbound, error) {
	var inb models.Inbound
	var acceptProxyInt int
	var enabledInt int
	var createdRaw string
	err := scanner.Scan(
		&inb.ID, &inb.NodeID, &inb.NodeName, &inb.NodeHost,
		&inb.Tag, &inb.Protocol, &inb.Engine,
		&inb.ListenPort, &inb.SettingsEnc, &acceptProxyInt, &enabledInt, &createdRaw, &inb.ClientCount,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scan inbound: %w", err)
	}
	inb.AcceptProxyProtocol = acceptProxyInt == 1
	inb.Enabled = enabledInt == 1
	inb.CreatedAt = parseSQLiteTime(createdRaw)
	if inb.SettingsEnc != "" {
		plain, decErr := s.enc.Decrypt(inb.SettingsEnc)
		if decErr != nil {
			return nil, fmt.Errorf("decrypt inbound settings: %w", decErr)
		}
		inb.SettingsJSON = plain
	} else {
		inb.SettingsJSON = "{}"
	}
	return &inb, nil
}
