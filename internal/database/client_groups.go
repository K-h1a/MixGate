package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"mixgate/internal/models"
)

func ExtractSearchQuery(raw string) (query string, extractedSubToken string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ""
	}
	lower := strings.ToLower(trimmed)
	idx := strings.Index(lower, "/sub/")
	if idx >= 0 {
		rest := trimmed[idx+len("/sub/"):]
		if qIdx := strings.IndexAny(rest, "?#/"); qIdx >= 0 {
			rest = rest[:qIdx]
		}
		if decoded, err := url.PathUnescape(rest); err == nil && strings.TrimSpace(decoded) != "" {
			rest = decoded
		}
		rest = strings.TrimSpace(rest)
		if rest != "" {
			return trimmed, rest
		}
	}
	return trimmed, ""
}

func (s *Store) backfillClientInbounds(ctx context.Context) error {
	rows, err := s.query(ctx, `
		SELECT ci.id, ci.config_enc
		FROM client_inbounds ci
		WHERE ci.config_enc != ''
		  AND ci.uuid = ''
		  AND ci.password = ''
		  AND ci.wg_public_key = ''
	`)
	if err != nil {
		return nil
	}
	defer rows.Close()

	type rowItem struct {
		id     int64
		cfgEnc string
	}
	var items []rowItem
	for rows.Next() {
		var it rowItem
		if err := rows.Scan(&it.id, &it.cfgEnc); err == nil {
			items = append(items, it)
		}
	}
	_ = rows.Close()

	for _, it := range items {
		plain, decErr := s.enc.Decrypt(it.cfgEnc)
		if decErr != nil || plain == "" {
			continue
		}
		fields := ExtractClientInboundFields(plain)
		wgPrivEnc := ""
		if fields.WGPrivateKey != "" {
			wgPrivEnc, _ = s.enc.Encrypt(fields.WGPrivateKey)
		}
		_, _ = s.exec(ctx, `
			UPDATE client_inbounds
			SET uuid = ?, password = ?, wg_private_key_enc = ?, wg_public_key = ?, wg_ip = ?, flow = ?
			WHERE id = ?
		`, fields.UUID, fields.Password, wgPrivEnc, fields.WGPublicKey, fields.WGIP, fields.Flow, it.id)
	}
	return nil
}

type ExtractedInboundFields struct {
	UUID         string
	Password     string
	WGPrivateKey string
	WGPublicKey  string
	WGIP         string
	Flow         string
}

func ExtractClientInboundFields(cfgJSON string) ExtractedInboundFields {
	var parsed struct {
		UUID       string `json:"uuid"`
		Password   string `json:"password"`
		PrivateKey string `json:"private_key"`
		PublicKey  string `json:"public_key"`
		AssignedIP string `json:"assigned_ip"`
		Address    string `json:"address"`
		Flow       string `json:"flow"`
		Peers      []struct {
			PrivateKey string `json:"private_key"`
			PublicKey  string `json:"public_key"`
			AssignedIP string `json:"assigned_ip"`
		} `json:"peers"`
	}
	_ = json.Unmarshal([]byte(cfgJSON), &parsed)
	out := ExtractedInboundFields{
		UUID:         strings.TrimSpace(parsed.UUID),
		Password:     strings.TrimSpace(parsed.Password),
		WGPrivateKey: strings.TrimSpace(parsed.PrivateKey),
		WGPublicKey:  strings.TrimSpace(parsed.PublicKey),
		WGIP:         strings.TrimSpace(parsed.AssignedIP),
		Flow:         strings.TrimSpace(parsed.Flow),
	}
	if out.WGIP == "" {
		out.WGIP = strings.TrimSpace(parsed.Address)
	}
	if len(parsed.Peers) > 0 {
		if out.WGPrivateKey == "" {
			out.WGPrivateKey = strings.TrimSpace(parsed.Peers[0].PrivateKey)
		}
		if out.WGPublicKey == "" {
			out.WGPublicKey = strings.TrimSpace(parsed.Peers[0].PublicKey)
		}
		if out.WGIP == "" {
			out.WGIP = strings.TrimSpace(parsed.Peers[0].AssignedIP)
		}
	}
	return out
}

func (s *Store) CreateClientGroup(ctx context.Context, g *models.ClientGroup) (int64, error) {
	ids := g.DefaultInboundIDs
	if ids == nil {
		ids = []int64{}
	}
	rawIDs, _ := json.Marshal(ids)
	color := strings.TrimSpace(g.Color)
	if color == "" {
		color = "#10b981"
	}
	id, err := s.insertID(ctx, `
		INSERT INTO client_groups (name, color, description, default_inbound_ids_json)
		VALUES (?, ?, ?, ?)
	`, strings.TrimSpace(g.Name), color, strings.TrimSpace(g.Description), string(rawIDs))
	if err != nil {
		return 0, fmt.Errorf("insert client group: %w", err)
	}
	return id, nil
}

func (s *Store) GetClientGroupByID(ctx context.Context, id int64) (*models.ClientGroup, error) {
	row := s.queryRow(ctx, clientGroupSelectQuery+" WHERE g.id = ?", id)
	return scanClientGroup(row)
}

func (s *Store) GetClientGroupByName(ctx context.Context, name string) (*models.ClientGroup, error) {
	row := s.queryRow(ctx, clientGroupSelectQuery+" WHERE LOWER(g.name) = LOWER(?)", strings.TrimSpace(name))
	return scanClientGroup(row)
}

func (s *Store) ListClientGroups(ctx context.Context) ([]models.ClientGroup, error) {
	rows, err := s.query(ctx, clientGroupSelectQuery+" ORDER BY g.created_at ASC, g.id ASC")
	if err != nil {
		return nil, fmt.Errorf("list client groups: %w", err)
	}
	defer rows.Close()
	out := make([]models.ClientGroup, 0)
	for rows.Next() {
		g, err := scanClientGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *g)
	}
	return out, rows.Err()
}

func (s *Store) UpdateClientGroup(ctx context.Context, g *models.ClientGroup) error {
	ids := g.DefaultInboundIDs
	if ids == nil {
		ids = []int64{}
	}
	rawIDs, _ := json.Marshal(ids)
	color := strings.TrimSpace(g.Color)
	if color == "" {
		color = "#10b981"
	}
	res, err := s.exec(ctx, `
		UPDATE client_groups
		SET name = ?, color = ?, description = ?, default_inbound_ids_json = ?
		WHERE id = ?
	`, strings.TrimSpace(g.Name), color, strings.TrimSpace(g.Description), string(rawIDs), g.ID)
	if err != nil {
		return fmt.Errorf("update client group: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteClientGroup(ctx context.Context, id int64) error {
	res, err := s.exec(ctx, "DELETE FROM client_groups WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete client group: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

const clientGroupSelectQuery = `
	SELECT
		g.id, g.name, g.color, g.description, g.default_inbound_ids_json, g.created_at,
		(SELECT COUNT(1) FROM clients c WHERE c.group_id = g.id AND c.deleted_at IS NULL) AS client_count
	FROM client_groups g
`

func scanClientGroup(scanner rowScanner) (*models.ClientGroup, error) {
	var g models.ClientGroup
	var defaultJSON, createdRaw string
	err := scanner.Scan(&g.ID, &g.Name, &g.Color, &g.Description, &defaultJSON, &createdRaw, &g.ClientCount)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scan client group: %w", err)
	}
	g.CreatedAt = parseSQLiteTime(createdRaw)
	if defaultJSON != "" {
		_ = json.Unmarshal([]byte(defaultJSON), &g.DefaultInboundIDs)
	}
	if g.DefaultInboundIDs == nil {
		g.DefaultInboundIDs = []int64{}
	}
	return &g, nil
}

func (s *Store) UpsertClientInbound(ctx context.Context, ci *models.ClientInbound) (int64, error) {
	cfgJSON := strings.TrimSpace(ci.ConfigJSON)
	if cfgJSON == "" {
		cfgJSON = "{}"
	}
	encCfg, err := s.enc.Encrypt(cfgJSON)
	if err != nil {
		return 0, fmt.Errorf("encrypt client_inbound config: %w", err)
	}
	fields := ExtractClientInboundFields(cfgJSON)
	if ci.UUID != "" {
		fields.UUID = ci.UUID
	}
	if ci.Password != "" {
		fields.Password = ci.Password
	}
	if ci.WGPrivateKey != "" {
		fields.WGPrivateKey = ci.WGPrivateKey
	}
	if ci.WGPublicKey != "" {
		fields.WGPublicKey = ci.WGPublicKey
	}
	if ci.WGIP != "" {
		fields.WGIP = ci.WGIP
	}
	if ci.Flow != "" {
		fields.Flow = ci.Flow
	}
	wgPrivEnc := ""
	if fields.WGPrivateKey != "" {
		wgPrivEnc, err = s.enc.Encrypt(fields.WGPrivateKey)
		if err != nil {
			return 0, fmt.Errorf("encrypt wg private key: %w", err)
		}
	}

	id, err := s.insertID(ctx, `
		INSERT INTO client_inbounds (
			client_id, inbound_id, uuid, password, wg_private_key_enc, wg_public_key, wg_ip, flow, config_enc, enabled
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(client_id, inbound_id) DO UPDATE SET
			uuid = excluded.uuid,
			password = excluded.password,
			wg_private_key_enc = excluded.wg_private_key_enc,
			wg_public_key = excluded.wg_public_key,
			wg_ip = excluded.wg_ip,
			flow = excluded.flow,
			config_enc = excluded.config_enc,
			enabled = excluded.enabled
	`,
		ci.ClientID, ci.InboundID, fields.UUID, fields.Password, wgPrivEnc, fields.WGPublicKey,
		fields.WGIP, fields.Flow, encCfg, boolToInt(ci.Enabled),
	)
	if err != nil {
		return 0, fmt.Errorf("upsert client_inbound: %w", err)
	}
	return id, nil
}

func (s *Store) DeleteClientInbound(ctx context.Context, clientID, inboundID int64) error {
	_, err := s.exec(ctx, "DELETE FROM client_inbounds WHERE client_id = ? AND inbound_id = ?", clientID, inboundID)
	return err
}

func (s *Store) ListClientInboundsByClient(ctx context.Context, clientID int64) ([]models.ClientInbound, error) {
	rows, err := s.query(ctx, `
		SELECT
			ci.id, ci.client_id, ci.inbound_id, i.tag, i.protocol, i.node_id, n.name,
			ci.uuid, ci.password, ci.wg_private_key_enc, ci.wg_public_key, ci.wg_ip,
			ci.flow, ci.config_enc, ci.last_rx_bytes, ci.last_tx_bytes,
			ci.upload_bytes, ci.download_bytes, ci.enabled, ci.created_at
		FROM client_inbounds ci
		JOIN inbounds i ON i.id = ci.inbound_id
		JOIN nodes n ON n.id = i.node_id
		WHERE ci.client_id = ?
		ORDER BY ci.id ASC
	`, clientID)
	if err != nil {
		return nil, fmt.Errorf("list client_inbounds: %w", err)
	}
	defer rows.Close()

	out := make([]models.ClientInbound, 0)
	for rows.Next() {
		ci, err := s.scanClientInbound(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *ci)
	}
	return out, rows.Err()
}

func (s *Store) ListClientInboundsByInbound(ctx context.Context, inboundID int64) ([]models.ClientInbound, error) {
	rows, err := s.query(ctx, `
		SELECT
			ci.id, ci.client_id, ci.inbound_id, i.tag, i.protocol, i.node_id, n.name,
			ci.uuid, ci.password, ci.wg_private_key_enc, ci.wg_public_key, ci.wg_ip,
			ci.flow, ci.config_enc, ci.last_rx_bytes, ci.last_tx_bytes,
			ci.upload_bytes, ci.download_bytes, ci.enabled, ci.created_at
		FROM client_inbounds ci
		JOIN clients c ON c.id = ci.client_id
		JOIN inbounds i ON i.id = ci.inbound_id
		JOIN nodes n ON n.id = i.node_id
		WHERE ci.inbound_id = ? AND c.deleted_at IS NULL
		ORDER BY ci.id ASC
	`, inboundID)
	if err != nil {
		return nil, fmt.Errorf("list client_inbounds by inbound: %w", err)
	}
	defer rows.Close()

	out := make([]models.ClientInbound, 0)
	for rows.Next() {
		ci, err := s.scanClientInbound(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *ci)
	}
	return out, rows.Err()
}

func (s *Store) ListNodeIDsForClient(ctx context.Context, clientID int64) ([]int64, error) {
	rows, err := s.query(ctx, `
		SELECT DISTINCT i.node_id
		FROM client_inbounds ci
		JOIN inbounds i ON i.id = ci.inbound_id
		WHERE ci.client_id = ?
		UNION
		SELECT i.node_id
		FROM clients c
		JOIN inbounds i ON i.id = c.inbound_id
		WHERE c.id = ?
	`, clientID, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]int64, 0)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err == nil && id > 0 {
			ids = append(ids, id)
		}
	}
	return ids, rows.Err()
}

func (s *Store) hydrateClientsInbounds(ctx context.Context, clients []models.Client) error {
	if len(clients) == 0 {
		return nil
	}
	placeholders := make([]string, len(clients))
	args := make([]any, len(clients))
	byID := make(map[int64]int, len(clients))
	for i := range clients {
		placeholders[i] = "?"
		args[i] = clients[i].ID
		byID[clients[i].ID] = i
		clients[i].InboundIDs = []int64{}
		clients[i].AttachedInbounds = []models.ClientInbound{}
	}
	query := fmt.Sprintf(`
		SELECT
			ci.id, ci.client_id, ci.inbound_id, i.tag, i.protocol, i.node_id, n.name,
			ci.uuid, ci.password, ci.wg_private_key_enc, ci.wg_public_key, ci.wg_ip,
			ci.flow, ci.config_enc, ci.last_rx_bytes, ci.last_tx_bytes,
			ci.upload_bytes, ci.download_bytes, ci.enabled, ci.created_at
		FROM client_inbounds ci
		JOIN inbounds i ON i.id = ci.inbound_id
		JOIN nodes n ON n.id = i.node_id
		WHERE ci.client_id IN (%s)
		ORDER BY ci.id ASC
	`, strings.Join(placeholders, ","))
	rows, err := s.query(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		ci, err := s.scanClientInbound(rows)
		if err != nil {
			return err
		}
		if idx, ok := byID[ci.ClientID]; ok {
			clients[idx].AttachedInbounds = append(clients[idx].AttachedInbounds, *ci)
			clients[idx].InboundIDs = append(clients[idx].InboundIDs, ci.InboundID)
		}
	}
	for i := range clients {
		if len(clients[i].InboundIDs) == 0 && clients[i].InboundID > 0 {
			clients[i].InboundIDs = []int64{clients[i].InboundID}
		}
	}
	return rows.Err()
}

func (s *Store) scanClientInbound(scanner rowScanner) (*models.ClientInbound, error) {
	var ci models.ClientInbound
	var enabledInt int
	var createdRaw string
	err := scanner.Scan(
		&ci.ID, &ci.ClientID, &ci.InboundID, &ci.InboundTag, &ci.InboundProtocol, &ci.NodeID, &ci.NodeName,
		&ci.UUID, &ci.Password, &ci.WGPrivateKeyEnc, &ci.WGPublicKey, &ci.WGIP,
		&ci.Flow, &ci.ConfigEnc, &ci.LastRxBytes, &ci.LastTxBytes,
		&ci.UploadBytes, &ci.DownloadBytes, &enabledInt, &createdRaw,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scan client_inbound: %w", err)
	}
	ci.Enabled = enabledInt == 1
	ci.CreatedAt = parseSQLiteTime(createdRaw)
	if ci.ConfigEnc != "" {
		if plain, decErr := s.enc.Decrypt(ci.ConfigEnc); decErr == nil {
			ci.ConfigJSON = plain
		}
	}
	if ci.ConfigJSON == "" {
		ci.ConfigJSON = "{}"
	}
	if ci.WGPrivateKeyEnc != "" {
		if plain, decErr := s.enc.Decrypt(ci.WGPrivateKeyEnc); decErr == nil {
			ci.WGPrivateKey = plain
		}
	}
	return &ci, nil
}

func (s *Store) ApplyClientInboundDeltaTelemetry(
	ctx context.Context,
	clientID int64,
	inboundID int64,
	deltaRxBytes, deltaTxBytes int64,
	online bool,
	onlineIPs []string,
	handshake *time.Time,
) (deltaBytes int64, autoDisabled bool, disableReason string, clientName string, err error) {
	if deltaRxBytes < 0 {
		deltaRxBytes = 0
	}
	if deltaTxBytes < 0 {
		deltaTxBytes = 0
	}
	c, err := s.GetClientByID(ctx, clientID)
	if err != nil {
		return 0, false, "", "", err
	}
	clientName = c.EmailOrName
	deltaBytes = deltaRxBytes + deltaTxBytes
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

	ipsToStore := onlineIPs
	if !online {
		ipsToStore = []string{}
	} else if ipsToStore == nil {
		ipsToStore = c.OnlineIPs
	}

	if inboundID > 0 && deltaBytes > 0 {
		_, _ = s.exec(ctx, `
			UPDATE client_inbounds
			SET upload_bytes = upload_bytes + ?,
				download_bytes = download_bytes + ?
			WHERE client_id = ? AND inbound_id = ?
		`, deltaTxBytes, deltaRxBytes, clientID, inboundID)
	}

	_, err = s.exec(ctx, `
		UPDATE clients
		SET traffic_used_bytes = traffic_used_bytes + ?,
			upload_bytes = upload_bytes + ?,
			download_bytes = download_bytes + ?,
			online = ?,
			last_online_at = ?,
			online_ips_json = ?,
			last_handshake = ?,
			first_connected_at = ?,
			expiry_time = ?,
			enabled = ?
		WHERE id = ?
	`, deltaBytes, deltaTxBytes, deltaRxBytes, boolToInt(online), lastOnlineVal, marshalStringList(ipsToStore), handshakeVal, firstConnVal, expiryVal, boolToInt(enabled), clientID)
	if err != nil {
		return 0, false, "", clientName, err
	}

	if inboundID > 0 && deltaBytes > 0 {
		_, _ = s.exec(ctx, `
			UPDATE inbounds
			SET used_bytes = used_bytes + ?
			WHERE id = ?
		`, deltaBytes, inboundID)
	}

	if deltaBytes > 0 {
		_, _ = s.exec(ctx, "UPDATE admins SET traffic_used_bytes = traffic_used_bytes + ? WHERE id = ?", deltaBytes, c.AdminID)
	}
	return deltaBytes, autoDisabled, disableReason, clientName, nil
}

func (s *Store) ApplyClientInboundTelemetryDetailed(
	ctx context.Context,
	clientID int64,
	inboundID int64,
	rxBytes, txBytes int64,
	online bool,
	handshake *time.Time,
) (deltaBytes int64, autoDisabled bool, disableReason string, clientName string, err error) {
	if inboundID <= 0 {
		return s.ApplyClientTelemetryDetailed(ctx, clientID, rxBytes, txBytes, online, handshake)
	}
	c, err := s.GetClientByID(ctx, clientID)
	if err != nil {
		return 0, false, "", "", err
	}
	clientName = c.EmailOrName

	var prevRx, prevTx int64
	hasJoinRow := true
	err = s.queryRow(ctx, `
		SELECT last_rx_bytes, last_tx_bytes FROM client_inbounds WHERE client_id = ? AND inbound_id = ?
	`, clientID, inboundID).Scan(&prevRx, &prevTx)
	if errors.Is(err, sql.ErrNoRows) {
		hasJoinRow = false
		prevRx = c.LastRxBytes
		prevTx = c.LastTxBytes
	} else if err != nil {
		return 0, false, "", clientName, err
	}

	var deltaRx, deltaTx int64
	if rxBytes >= prevRx {
		deltaRx = rxBytes - prevRx
	} else {
		deltaRx = rxBytes
	}
	if txBytes >= prevTx {
		deltaTx = txBytes - prevTx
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

	if hasJoinRow {
		_, _ = s.exec(ctx, `
			UPDATE client_inbounds
			SET last_rx_bytes = ?, last_tx_bytes = ?,
				upload_bytes = upload_bytes + ?,
				download_bytes = download_bytes + ?
			WHERE client_id = ? AND inbound_id = ?
		`, rxBytes, txBytes, deltaTx, deltaRx, clientID, inboundID)
	}

	_, err = s.exec(ctx, `
		UPDATE clients
		SET traffic_used_bytes = traffic_used_bytes + ?,
			upload_bytes = upload_bytes + ?,
			download_bytes = download_bytes + ?,
			last_rx_bytes = CASE WHEN inbound_id = ? THEN ? ELSE last_rx_bytes END,
			last_tx_bytes = CASE WHEN inbound_id = ? THEN ? ELSE last_tx_bytes END,
			online = ?,
			last_online_at = ?,
			last_handshake = ?,
			first_connected_at = ?,
			expiry_time = ?,
			enabled = ?
		WHERE id = ?
	`, deltaBytes, deltaTx, deltaRx, inboundID, rxBytes, inboundID, txBytes, boolToInt(online), lastOnlineVal, handshakeVal, firstConnVal, expiryVal, boolToInt(enabled), clientID)
	if err != nil {
		return 0, false, "", clientName, err
	}

	if inboundID > 0 && deltaBytes > 0 {
		_, _ = s.exec(ctx, `
			UPDATE inbounds
			SET used_bytes = used_bytes + ?
			WHERE id = ?
		`, deltaBytes, inboundID)
	}

	if deltaBytes > 0 {
		_, _ = s.exec(ctx, "UPDATE admins SET traffic_used_bytes = traffic_used_bytes + ? WHERE id = ?", deltaBytes, c.AdminID)
	}
	return deltaBytes, autoDisabled, disableReason, clientName, nil
}
