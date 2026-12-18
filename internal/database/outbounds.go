package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"mixgate/internal/models"
)

const outboundSelectQuery = `
	SELECT
		o.id, o.node_id, n.name, n.host, o.tag, o.protocol,
		o.settings_enc, o.enabled, o.last_ping_ms, o.last_tested_at,
		o.created_at, o.updated_at,
		(
			SELECT COUNT(1)
			FROM routing_rules r
			WHERE r.enabled = 1 AND (r.outbound_id = o.id OR (r.use_warp = 1 AND r.warp_outbound_id = o.id))
		) AS bound_inbounds_count
	FROM outbounds o
	JOIN nodes n ON n.id = o.node_id
`

func (s *Store) CreateOutbound(ctx context.Context, out *models.Outbound) (*models.Outbound, error) {
	encSettings, err := s.enc.Encrypt(out.SettingsJSON)
	if err != nil {
		return nil, fmt.Errorf("encrypt outbound settings: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO outbounds (node_id, tag, protocol, settings_enc, enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, out.NodeID, out.Tag, out.Protocol, encSettings, boolToInt(out.Enabled), now, now)
	if err != nil {
		return nil, fmt.Errorf("insert outbound: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return s.GetOutboundByID(ctx, id)
}

func (s *Store) GetOutboundByID(ctx context.Context, id int64) (*models.Outbound, error) {
	row := s.db.QueryRowContext(ctx, outboundSelectQuery+" WHERE o.id = ?", id)
	return s.scanOutbound(row)
}

func (s *Store) ListOutbounds(ctx context.Context, nodeID int64, protocol string) ([]models.Outbound, error) {
	q := outboundSelectQuery
	conds := make([]string, 0, 2)
	args := make([]any, 0, 2)
	if nodeID > 0 {
		conds = append(conds, "o.node_id = ?")
		args = append(args, nodeID)
	}
	if p := strings.TrimSpace(strings.ToLower(protocol)); p != "" {
		conds = append(conds, "o.protocol = ?")
		args = append(args, p)
	}
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	q += " ORDER BY o.id ASC"

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list outbounds: %w", err)
	}
	defer rows.Close()

	list := make([]models.Outbound, 0)
	for rows.Next() {
		item, err := s.scanOutbound(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *item)
	}
	return list, rows.Err()
}

func (s *Store) UpdateOutbound(ctx context.Context, out *models.Outbound) (*models.Outbound, error) {
	encSettings, err := s.enc.Encrypt(out.SettingsJSON)
	if err != nil {
		return nil, fmt.Errorf("encrypt outbound settings: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx, `
		UPDATE outbounds
		SET tag = ?, protocol = ?, settings_enc = ?, enabled = ?, updated_at = ?
		WHERE id = ?
	`, out.Tag, out.Protocol, encSettings, boolToInt(out.Enabled), now, out.ID)
	if err != nil {
		return nil, fmt.Errorf("update outbound: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if affected == 0 {
		return nil, ErrNotFound
	}
	return s.GetOutboundByID(ctx, out.ID)
}

func (s *Store) UpdateOutboundPing(ctx context.Context, id int64, pingMs *int, testedAt time.Time) error {
	var pingVal any
	if pingMs != nil {
		pingVal = *pingMs
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE outbounds
		SET last_ping_ms = ?, last_tested_at = ?, updated_at = ?
		WHERE id = ?
	`, pingVal, testedAt.UTC().Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339), id)
	if err != nil {
		return fmt.Errorf("update outbound ping: %w", err)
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

func (s *Store) DeleteOutbound(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM outbounds WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete outbound: %w", err)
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

func (s *Store) scanOutbound(scanner rowScanner) (*models.Outbound, error) {
	var out models.Outbound
	var enabledInt int
	var lastPing sql.NullInt64
	var lastTested sql.NullString
	var createdRaw string
	var updatedRaw string

	err := scanner.Scan(
		&out.ID, &out.NodeID, &out.NodeName, &out.NodeHost,
		&out.Tag, &out.Protocol, &out.SettingsEnc, &enabledInt,
		&lastPing, &lastTested, &createdRaw, &updatedRaw,
		&out.BoundInboundsCount,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scan outbound: %w", err)
	}

	out.Enabled = enabledInt == 1
	if lastPing.Valid {
		v := int(lastPing.Int64)
		out.LastPingMs = &v
	}
	if lastTested.Valid && strings.TrimSpace(lastTested.String) != "" {
		t := parseSQLiteTime(lastTested.String)
		out.LastTestedAt = &t
	}
	out.CreatedAt = parseSQLiteTime(createdRaw)
	out.UpdatedAt = parseSQLiteTime(updatedRaw)

	if out.SettingsEnc != "" {
		plain, decErr := s.enc.Decrypt(out.SettingsEnc)
		if decErr != nil {
			return nil, fmt.Errorf("decrypt outbound settings: %w", decErr)
		}
		out.SettingsJSON = plain
	} else {
		out.SettingsJSON = "{}"
	}
	return &out, nil
}
