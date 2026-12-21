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

func (s *Store) CreateClient(ctx context.Context, client *models.Client) (int64, error) {
	encCfg, err := s.enc.Encrypt(client.ConfigJSON)
	if err != nil {
		return 0, fmt.Errorf("encrypt client config: %w", err)
	}
	var expiryVal any
	if client.ExpiryTime != nil {
		expiryVal = client.ExpiryTime.UTC().Format(time.RFC3339)
	}
	var groupVal any
	if client.GroupID != nil && *client.GroupID > 0 {
		groupVal = *client.GroupID
	}
	id, err := s.insertID(ctx, `
		INSERT INTO clients (
			admin_id, inbound_id, group_id, note, email_or_name, sub_token, config_enc,
			traffic_limit_bytes, traffic_used_bytes, expiry_time,
			on_hold, on_hold_duration_sec, max_devices, enabled
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		client.AdminID, client.InboundID, groupVal, strings.TrimSpace(client.Note), client.EmailOrName, client.SubToken, encCfg,
		client.TrafficLimitBytes, client.TrafficUsedBytes, expiryVal,
		boolToInt(client.OnHold), client.OnHoldDurationSec, client.MaxDevices, boolToInt(client.Enabled),
	)
	if err != nil {
		return 0, fmt.Errorf("insert client: %w", err)
	}
	if client.InboundID > 0 {
		_, _ = s.UpsertClientInbound(ctx, &models.ClientInbound{
			ClientID:   id,
			InboundID:  client.InboundID,
			ConfigJSON: client.ConfigJSON,
			Enabled:    client.Enabled,
		})
	}
	return id, nil
}

func (s *Store) GetClientByID(ctx context.Context, id int64) (*models.Client, error) {
	row := s.queryRow(ctx, clientSelectQuery+" WHERE c.id = ? AND c.deleted_at IS NULL", id)
	c, err := s.scanClient(row)
	if err != nil {
		return nil, err
	}
	slice := []models.Client{*c}
	if hErr := s.hydrateClientsInbounds(ctx, slice); hErr == nil {
		*c = slice[0]
	}
	return c, nil
}

type ClientFilter struct {
	AdminID   int64
	NodeID    int64
	InboundID int64
	GroupID   int64
	Status    string
	Search    string
	Sort      string
}

func (s *Store) ListClients(ctx context.Context, f ClientFilter) ([]models.Client, error) {
	conds := []string{"c.deleted_at IS NULL"}
	args := []any{}

	if f.AdminID > 0 {
		conds = append(conds, "c.admin_id = ?")
		args = append(args, f.AdminID)
	}
	if f.NodeID > 0 {
		conds = append(conds, "(i.node_id = ? OR EXISTS (SELECT 1 FROM client_inbounds ci2 JOIN inbounds i2 ON i2.id = ci2.inbound_id WHERE ci2.client_id = c.id AND i2.node_id = ?))")
		args = append(args, f.NodeID, f.NodeID)
	}
	if f.InboundID > 0 {
		conds = append(conds, "(c.inbound_id = ? OR EXISTS (SELECT 1 FROM client_inbounds ci3 WHERE ci3.client_id = c.id AND ci3.inbound_id = ?))")
		args = append(args, f.InboundID, f.InboundID)
	}
	if f.GroupID > 0 {
		conds = append(conds, "c.group_id = ?")
		args = append(args, f.GroupID)
	}
	switch f.Status {
	case "active":
		conds = append(conds, "c.enabled = 1")
	case "disabled":
		conds = append(conds, "c.enabled = 0")
	case "online":
		conds = append(conds, "c.online = 1")
	case "on_hold":
		conds = append(conds, "c.on_hold = 1 AND c.first_connected_at IS NULL")
	}
	if rawQ, subTok := ExtractSearchQuery(f.Search); rawQ != "" {
		if subTok != "" {
			patTok := "%" + strings.ToLower(subTok) + "%"
			conds = append(conds, "(LOWER(c.sub_token) = LOWER(?) OR LOWER(c.sub_token) LIKE ?)")
			args = append(args, subTok, patTok)
		} else {
			pat := "%" + strings.ToLower(rawQ) + "%"
			conds = append(conds, `(
				LOWER(c.email_or_name) LIKE ?
				OR LOWER(c.note) LIKE ?
				OR LOWER(c.sub_token) LIKE ?
				OR LOWER(i.tag) LIKE ?
				OR EXISTS (SELECT 1 FROM client_inbounds ci4 WHERE ci4.client_id = c.id AND LOWER(ci4.uuid) LIKE ?)
			)`)
			args = append(args, pat, pat, pat, pat, pat)
		}
	}

	orderClause := " ORDER BY c.created_at ASC, c.id ASC"
	switch strings.ToLower(strings.TrimSpace(f.Sort)) {
	case "newest", "created_desc", "id_desc":
		orderClause = " ORDER BY c.created_at DESC, c.id DESC"
	case "name_asc":
		orderClause = " ORDER BY LOWER(c.email_or_name) ASC, c.id ASC"
	case "name_desc":
		orderClause = " ORDER BY LOWER(c.email_or_name) DESC, c.id DESC"
	case "traffic_desc":
		orderClause = " ORDER BY c.traffic_used_bytes DESC, c.id ASC"
	}

	q := clientSelectQuery + " WHERE " + strings.Join(conds, " AND ") + orderClause
	rows, err := s.query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list clients: %w", err)
	}
	defer rows.Close()

	list := make([]models.Client, 0)
	for rows.Next() {
		c, err := s.scanClient(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.hydrateClientsInbounds(ctx, list); err != nil {
		return nil, err
	}
	return list, nil
}

func (s *Store) ListActiveClientsByInbound(ctx context.Context, inboundID int64) ([]models.Client, error) {
	rows, err := s.query(ctx, `
		SELECT
			c.id, c.admin_id, a.username, ci.inbound_id, i.tag, i.protocol,
			i.node_id, n.name, c.group_id, COALESCE(g.name, ''), COALESCE(g.color, ''), c.note,
			c.email_or_name, c.sub_token,
			CASE WHEN ci.config_enc != '' THEN ci.config_enc ELSE c.config_enc END,
			c.traffic_limit_bytes, c.traffic_used_bytes, c.upload_bytes, c.download_bytes,
			ci.last_rx_bytes, ci.last_tx_bytes,
			c.expiry_time, c.on_hold, c.on_hold_duration_sec, c.first_connected_at,
			c.max_devices, c.online, c.last_online_at, c.online_ips_json, c.last_handshake,
			c.flapping_count, c.throttled,
			c.enabled, c.deleted_at, c.created_at
		FROM client_inbounds ci
		JOIN clients c ON c.id = ci.client_id
		JOIN admins a ON a.id = c.admin_id
		JOIN inbounds i ON i.id = ci.inbound_id
		JOIN nodes n ON n.id = i.node_id
		LEFT JOIN client_groups g ON g.id = c.group_id
		WHERE ci.inbound_id = ? AND ci.enabled = 1 AND c.deleted_at IS NULL AND c.enabled = 1
		ORDER BY c.id ASC
	`, inboundID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := make([]models.Client, 0)
	for rows.Next() {
		c, err := s.scanClient(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *c)
	}
	return list, rows.Err()
}

func (s *Store) UpdateClient(ctx context.Context, client *models.Client) error {
	encCfg, err := s.enc.Encrypt(client.ConfigJSON)
	if err != nil {
		return fmt.Errorf("encrypt client config: %w", err)
	}
	var expiryVal any
	if client.ExpiryTime != nil {
		expiryVal = client.ExpiryTime.UTC().Format(time.RFC3339)
	}
	var groupVal any
	if client.GroupID != nil && *client.GroupID > 0 {
		groupVal = *client.GroupID
	}
	res, err := s.exec(ctx, `
		UPDATE clients
		SET inbound_id = ?, group_id = ?, note = ?, email_or_name = ?, config_enc = ?, traffic_limit_bytes = ?,
			expiry_time = ?, on_hold = ?, on_hold_duration_sec = ?,
			max_devices = ?, enabled = ?
		WHERE id = ? AND deleted_at IS NULL
	`,
		client.InboundID, groupVal, strings.TrimSpace(client.Note), client.EmailOrName, encCfg, client.TrafficLimitBytes,
		expiryVal, boolToInt(client.OnHold), client.OnHoldDurationSec,
		client.MaxDevices, boolToInt(client.Enabled), client.ID,
	)
	if err != nil {
		return fmt.Errorf("update client: %w", err)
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

func (s *Store) ResetClientTraffic(ctx context.Context, id int64) error {
	res, err := s.exec(ctx, `
		UPDATE clients
		SET traffic_used_bytes = 0, upload_bytes = 0, download_bytes = 0, last_rx_bytes = 0, last_tx_bytes = 0
		WHERE id = ? AND deleted_at IS NULL
	`, id)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	_, _ = s.exec(ctx, "UPDATE client_inbounds SET last_rx_bytes = 0, last_tx_bytes = 0, upload_bytes = 0, download_bytes = 0 WHERE client_id = ?", id)
	return nil
}

func (s *Store) SetClientEnabled(ctx context.Context, id int64, enabled bool) error {
	res, err := s.exec(ctx, "UPDATE clients SET enabled = ? WHERE id = ? AND deleted_at IS NULL", boolToInt(enabled), id)
	if err != nil {
		return err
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

func (s *Store) SetClientThrottled(ctx context.Context, id int64, throttled bool) error {
	_, err := s.exec(ctx, "UPDATE clients SET throttled = ? WHERE id = ? AND deleted_at IS NULL", boolToInt(throttled), id)
	return err
}

func (s *Store) SoftDeleteClient(ctx context.Context, id int64) error {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.exec(ctx, "UPDATE clients SET deleted_at = ?, enabled = 0, online = 0 WHERE id = ? AND deleted_at IS NULL", now, id)
	if err != nil {
		return err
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

func (s *Store) ApplyClientTelemetry(
	ctx context.Context,
	clientID int64,
	rxBytes, txBytes int64,
	online bool,
	handshake *time.Time,
) (deltaBytes int64, autoDisabled bool, err error) {
	deltaBytes, autoDisabled, _, _, err = s.ApplyClientTelemetryDetailed(ctx, clientID, rxBytes, txBytes, online, handshake)
	return deltaBytes, autoDisabled, err
}

func (s *Store) ApplyClientTelemetryDetailed(
	ctx context.Context,
	clientID int64,
	rxBytes, txBytes int64,
	online bool,
	handshake *time.Time,
) (deltaBytes int64, autoDisabled bool, disableReason string, clientName string, err error) {
	c, err := s.GetClientByID(ctx, clientID)
	if err != nil {
		return 0, false, "", "", err
	}
	clientName = c.EmailOrName

	var deltaRx, deltaTx int64
	if rxBytes >= c.LastRxBytes {
		deltaRx = rxBytes - c.LastRxBytes
	} else {
		deltaRx = rxBytes
	}
	if txBytes >= c.LastTxBytes {
		deltaTx = txBytes - c.LastTxBytes
	} else {
		deltaTx = txBytes
	}
	if deltaRx < 0 {
		deltaRx = 0
	}
	if deltaTx < 0 {
		deltaTx = 0
	}
	deltaBytes = deltaRx + deltaTx
	newUsed := c.TrafficUsedBytes + deltaBytes

	now := time.Now().UTC()
	firstConn := c.FirstConnectedAt
	expiry := c.ExpiryTime
	if c.OnHold && firstConn == nil && (deltaBytes > 0 || (handshake != nil && !handshake.IsZero()) || online) {
		t := now
		firstConn = &t
		if c.OnHoldDurationSec > 0 {
			exp := now.Add(time.Duration(c.OnHoldDurationSec) * time.Second)
			expiry = &exp
		}
	}

	enabled := c.Enabled
	if enabled && c.TrafficLimitBytes > 0 && newUsed >= c.TrafficLimitBytes {
		enabled = false
		autoDisabled = true
		disableReason = "quota_reached"
	}
	if enabled && expiry != nil && now.After(*expiry) {
		enabled = false
		autoDisabled = true
		disableReason = "expired"
	}

	var firstConnVal, expiryVal, handshakeVal, lastOnlineVal any
	if firstConn != nil {
		firstConnVal = firstConn.UTC().Format(time.RFC3339)
	}
	if expiry != nil {
		expiryVal = expiry.UTC().Format(time.RFC3339)
	}
	if handshake != nil && !handshake.IsZero() {
		handshakeVal = handshake.UTC().Format(time.RFC3339)
	} else if c.LastHandshake != nil {
		handshakeVal = c.LastHandshake.UTC().Format(time.RFC3339)
	}
	if online || deltaBytes > 0 {
		lastOnlineVal = now.Format(time.RFC3339)
	} else if c.LastOnlineAt != nil {
		lastOnlineVal = c.LastOnlineAt.UTC().Format(time.RFC3339)
	}

	_, err = s.exec(ctx, `
		UPDATE clients
		SET traffic_used_bytes = traffic_used_bytes + ?,
			upload_bytes = upload_bytes + ?,
			download_bytes = download_bytes + ?,
			last_rx_bytes = ?,
			last_tx_bytes = ?,
			online = ?,
			last_online_at = ?,
			last_handshake = ?,
			first_connected_at = ?,
			expiry_time = ?,
			enabled = ?
		WHERE id = ?
	`, deltaBytes, deltaTx, deltaRx, rxBytes, txBytes, boolToInt(online), lastOnlineVal, handshakeVal, firstConnVal, expiryVal, boolToInt(enabled), clientID)
	if err != nil {
		return 0, false, "", clientName, err
	}

	if deltaBytes > 0 {
		_, _ = s.exec(ctx, "UPDATE admins SET traffic_used_bytes = traffic_used_bytes + ? WHERE id = ?", deltaBytes, c.AdminID)
	}
	return deltaBytes, autoDisabled, disableReason, clientName, nil
}

func (s *Store) RecordClientFlapping(ctx context.Context, clientID int64, throttle bool) error {
	_, err := s.exec(ctx, `
		UPDATE clients
		SET flapping_count = flapping_count + 1,
			throttled = CASE WHEN ? = 1 THEN 1 ELSE throttled END
		WHERE id = ?
	`, boolToInt(throttle), clientID)
	return err
}

func (s *Store) CountAdminActiveClients(ctx context.Context, adminID int64) (int64, error) {
	var count int64
	err := s.queryRow(ctx, "SELECT COUNT(1) FROM clients WHERE admin_id = ? AND deleted_at IS NULL", adminID).Scan(&count)
	return count, err
}

func (s *Store) GetDashboardTotals(ctx context.Context, adminID int64) (totalUsers, onlineUsers, deletedClients, totalTraffic int64, err error) {
	if adminID > 0 {
		err = s.queryRow(ctx, `
			SELECT
				COALESCE(SUM(CASE WHEN deleted_at IS NULL THEN 1 ELSE 0 END), 0),
				COALESCE(SUM(CASE WHEN deleted_at IS NULL AND online = 1 THEN 1 ELSE 0 END), 0),
				COALESCE(SUM(CASE WHEN deleted_at IS NOT NULL THEN 1 ELSE 0 END), 0),
				COALESCE(SUM(traffic_used_bytes), 0)
			FROM clients
			WHERE admin_id = ?
		`, adminID).Scan(&totalUsers, &onlineUsers, &deletedClients, &totalTraffic)
		return
	}
	err = s.queryRow(ctx, `
		SELECT
			COALESCE(SUM(CASE WHEN deleted_at IS NULL THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN deleted_at IS NULL AND online = 1 THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN deleted_at IS NOT NULL THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(traffic_used_bytes), 0)
		FROM clients
	`).Scan(&totalUsers, &onlineUsers, &deletedClients, &totalTraffic)
	return
}

const clientSelectQuery = `
	SELECT
		c.id, c.admin_id, a.username, c.inbound_id, i.tag, i.protocol,
		i.node_id, n.name, c.group_id, COALESCE(g.name, ''), COALESCE(g.color, ''), c.note,
		c.email_or_name, c.sub_token, c.config_enc,
		c.traffic_limit_bytes, c.traffic_used_bytes, c.upload_bytes, c.download_bytes,
		c.last_rx_bytes, c.last_tx_bytes,
		c.expiry_time, c.on_hold, c.on_hold_duration_sec, c.first_connected_at,
		c.max_devices, c.online, c.last_online_at, c.online_ips_json, c.last_handshake,
		c.flapping_count, c.throttled,
		c.enabled, c.deleted_at, c.created_at
	FROM clients c
	JOIN admins a ON a.id = c.admin_id
	JOIN inbounds i ON i.id = c.inbound_id
	JOIN nodes n ON n.id = i.node_id
	LEFT JOIN client_groups g ON g.id = c.group_id
`

func (s *Store) scanClient(scanner rowScanner) (*models.Client, error) {
	var c models.Client
	var groupID sql.NullInt64
	var expiryRaw, firstConnRaw, lastOnlineRaw, handshakeRaw, deletedRaw sql.NullString
	var onlineIPsRaw, createdRaw string
	var onHoldInt, onlineInt, throttledInt, enabledInt int
	err := scanner.Scan(
		&c.ID, &c.AdminID, &c.AdminUsername, &c.InboundID, &c.InboundTag, &c.InboundProtocol,
		&c.NodeID, &c.NodeName, &groupID, &c.GroupName, &c.GroupColor, &c.Note,
		&c.EmailOrName, &c.SubToken, &c.ConfigEnc,
		&c.TrafficLimitBytes, &c.TrafficUsedBytes, &c.UploadBytes, &c.DownloadBytes,
		&c.LastRxBytes, &c.LastTxBytes,
		&expiryRaw, &onHoldInt, &c.OnHoldDurationSec, &firstConnRaw,
		&c.MaxDevices, &onlineInt, &lastOnlineRaw, &onlineIPsRaw, &handshakeRaw,
		&c.FlappingCount, &throttledInt,
		&enabledInt, &deletedRaw, &createdRaw,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scan client: %w", err)
	}
	if groupID.Valid && groupID.Int64 > 0 {
		gid := groupID.Int64
		c.GroupID = &gid
	}
	c.OnHold = onHoldInt == 1
	c.Online = onlineInt == 1
	c.Throttled = throttledInt == 1
	c.Enabled = enabledInt == 1
	c.CreatedAt = parseSQLiteTime(createdRaw)
	c.OnlineIPs = unmarshalStringList(onlineIPsRaw)
	c.OnlineDeviceCount = len(c.OnlineIPs)
	if expiryRaw.Valid && expiryRaw.String != "" {
		t := parseSQLiteTime(expiryRaw.String)
		if !t.IsZero() {
			c.ExpiryTime = &t
		}
	}
	if firstConnRaw.Valid && firstConnRaw.String != "" {
		t := parseSQLiteTime(firstConnRaw.String)
		if !t.IsZero() {
			c.FirstConnectedAt = &t
		}
	}
	if lastOnlineRaw.Valid && lastOnlineRaw.String != "" {
		t := parseSQLiteTime(lastOnlineRaw.String)
		if !t.IsZero() {
			c.LastOnlineAt = &t
		}
	}
	if handshakeRaw.Valid && handshakeRaw.String != "" {
		t := parseSQLiteTime(handshakeRaw.String)
		if !t.IsZero() {
			c.LastHandshake = &t
		}
	}
	if deletedRaw.Valid && deletedRaw.String != "" {
		t := parseSQLiteTime(deletedRaw.String)
		if !t.IsZero() {
			c.DeletedAt = &t
		}
	}
	if c.ConfigEnc != "" {
		plain, decErr := s.enc.Decrypt(c.ConfigEnc)
		if decErr != nil {
			return nil, fmt.Errorf("decrypt client config: %w", decErr)
		}
		c.ConfigJSON = plain
	} else {
		c.ConfigJSON = "{}"
	}
	return &c, nil
}
