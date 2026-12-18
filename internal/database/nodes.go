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

func (s *Store) CreateEnrollmentToken(ctx context.Context, tokenHash, targetType, nodeName string, expiresAt time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO enrollment_tokens (token_hash, target_type, node_name, expires_at, used)
		VALUES (?, ?, ?, ?, 0)
	`, tokenHash, targetType, nodeName, expiresAt.UTC().Format(time.RFC3339))
	if err != nil {
		return 0, fmt.Errorf("insert enrollment token: %w", err)
	}
	return res.LastInsertId()
}

func (s *Store) GetValidEnrollmentToken(ctx context.Context, tokenHash string) (*models.EnrollmentToken, error) {
	var tok models.EnrollmentToken
	var expiresRaw, createdRaw string
	var usedInt int
	err := s.db.QueryRowContext(ctx, `
		SELECT id, token_hash, target_type, node_name, expires_at, used, created_at
		FROM enrollment_tokens
		WHERE token_hash = ?
	`, tokenHash).Scan(&tok.ID, &tok.TokenHash, &tok.TargetType, &tok.NodeName, &expiresRaw, &usedInt, &createdRaw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("select enrollment token: %w", err)
	}
	tok.ExpiresAt = parseSQLiteTime(expiresRaw)
	tok.CreatedAt = parseSQLiteTime(createdRaw)
	tok.Used = usedInt == 1
	if tok.Used {
		return nil, errors.New("enrollment token already used")
	}
	if time.Now().UTC().After(tok.ExpiresAt) {
		return nil, errors.New("enrollment token expired")
	}
	return &tok, nil
}

func (s *Store) ConsumeEnrollmentToken(ctx context.Context, tokenHash string) (*models.EnrollmentToken, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin token tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var tok models.EnrollmentToken
	var expiresRaw, createdRaw string
	var usedInt int
	err = tx.QueryRowContext(ctx, `
		SELECT id, token_hash, target_type, node_name, expires_at, used, created_at
		FROM enrollment_tokens
		WHERE token_hash = ?
	`, tokenHash).Scan(&tok.ID, &tok.TokenHash, &tok.TargetType, &tok.NodeName, &expiresRaw, &usedInt, &createdRaw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("select enrollment token: %w", err)
	}
	tok.ExpiresAt = parseSQLiteTime(expiresRaw)
	tok.CreatedAt = parseSQLiteTime(createdRaw)
	tok.Used = usedInt == 1

	if tok.Used {
		return nil, errors.New("enrollment token already used")
	}
	if time.Now().UTC().After(tok.ExpiresAt) {
		return nil, errors.New("enrollment token expired")
	}

	res, err := tx.ExecContext(ctx, "UPDATE enrollment_tokens SET used = 1 WHERE id = ? AND used = 0", tok.ID)
	if err != nil {
		return nil, fmt.Errorf("mark token used: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil || affected == 0 {
		return nil, errors.New("enrollment token already used")
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit token consumption: %w", err)
	}
	tok.Used = true
	return &tok, nil
}

func (s *Store) CreateNode(ctx context.Context, node *models.Node) (int64, error) {
	errLogJSON, _ := json.Marshal(node.ErrorLogs)
	if len(errLogJSON) == 0 {
		errLogJSON = []byte("[]")
	}
	engJSON, _ := json.Marshal(node.EngineStatus)
	if len(engJSON) == 0 {
		engJSON = []byte("{}")
	}
	nodeRole := node.NodeRole
	if nodeRole == "" {
		nodeRole = models.NodeRoleMix
	}
	var lastSeen any
	if node.LastSeen != nil {
		lastSeen = node.LastSeen.UTC().Format(time.RFC3339)
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO nodes (
			node_uuid, name, host, node_role, agent_version, cert_fingerprint, status,
			cpu_usage, ram_usage, disk_usage, net_rx_rate, net_tx_rate,
			active_clients, engine_status_json, last_error, error_log_json, last_seen
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		node.NodeUUID, node.Name, node.Host, nodeRole, node.AgentVersion, node.CertFingerprint, node.Status,
		node.CPUUsage, node.RAMUsage, node.DiskUsage, node.NetRxRate, node.NetTxRate,
		node.ActiveClients, string(engJSON), node.LastError, string(errLogJSON), lastSeen,
	)
	if err != nil {
		return 0, fmt.Errorf("insert node: %w", err)
	}
	return res.LastInsertId()
}

func (s *Store) GetNodeByID(ctx context.Context, id int64) (*models.Node, error) {
	row := s.db.QueryRowContext(ctx, nodeSelectQuery+" WHERE id = ?", id)
	return scanNode(row)
}

func (s *Store) GetNodeByUUID(ctx context.Context, nodeUUID string) (*models.Node, error) {
	row := s.db.QueryRowContext(ctx, nodeSelectQuery+" WHERE node_uuid = ?", nodeUUID)
	return scanNode(row)
}

func (s *Store) ListNodes(ctx context.Context) ([]models.Node, error) {
	rows, err := s.db.QueryContext(ctx, nodeSelectQuery+" ORDER BY id ASC")
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	defer rows.Close()

	nodes := make([]models.Node, 0)
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, *n)
	}
	return nodes, rows.Err()
}

func (s *Store) UpdateNodeTelemetry(
	ctx context.Context,
	nodeID int64,
	agentVersion string,
	cpu, ram, disk float64,
	rxRate, txRate int64,
	activeClients int,
	errs []string,
) error {
	return s.UpdateNodeTelemetryFull(ctx, nodeID, agentVersion, cpu, ram, disk, rxRate, txRate, activeClients, models.NodeEngineStatus{}, errs)
}

func (s *Store) UpdateNodeTelemetryFull(
	ctx context.Context,
	nodeID int64,
	agentVersion string,
	cpu, ram, disk float64,
	rxRate, txRate int64,
	activeClients int,
	engineStatus models.NodeEngineStatus,
	errs []string,
) error {
	now := time.Now().UTC().Format(time.RFC3339)
	engBytes, _ := json.Marshal(engineStatus)
	if len(engBytes) == 0 {
		engBytes = []byte("{}")
	}

	var existingLogs []string
	var existingLastErr string
	if prev, err := s.GetNodeByID(ctx, nodeID); err == nil && prev != nil {
		existingLogs = prev.ErrorLogs
		existingLastErr = prev.LastError
	}

	lastErr := existingLastErr
	if len(errs) > 0 {
		ts := time.Now().UTC().Format("15:04:05")
		for _, e := range errs {
			if e == "" {
				continue
			}
			lastErr = e
			existingLogs = append(existingLogs, fmt.Sprintf("[%s] %s", ts, e))
		}
		if len(existingLogs) > 20 {
			existingLogs = existingLogs[len(existingLogs)-20:]
		}
	} else if engineStatus.XrayError != "" {
		lastErr = engineStatus.XrayError
	} else if engineStatus.WGError != "" {
		lastErr = engineStatus.WGError
	}
	errBytes, _ := json.Marshal(existingLogs)
	if existingLogs == nil {
		errBytes = []byte("[]")
	}

	_, err := s.db.ExecContext(ctx, `
		UPDATE nodes
		SET status = 'online',
			agent_version = CASE WHEN ? != '' THEN ? ELSE agent_version END,
			cpu_usage = ?,
			ram_usage = ?,
			disk_usage = ?,
			net_rx_rate = ?,
			net_tx_rate = ?,
			active_clients = ?,
			engine_status_json = ?,
			last_error = ?,
			error_log_json = ?,
			last_seen = ?
		WHERE id = ?
	`, agentVersion, agentVersion, cpu, ram, disk, rxRate, txRate, activeClients, string(engBytes), lastErr, string(errBytes), now, nodeID)
	if err != nil {
		return fmt.Errorf("update node telemetry: %w", err)
	}

	_, _ = s.db.ExecContext(ctx, `
		INSERT INTO traffic_history (node_id, rx_bytes, tx_bytes, online_clients, recorded_at)
		VALUES (?, ?, ?, ?, ?)
	`, nodeID, rxRate, txRate, activeClients, now)

	_, _ = s.db.ExecContext(ctx, `
		DELETE FROM traffic_history
		WHERE id NOT IN (SELECT id FROM traffic_history ORDER BY id DESC LIMIT 500)
	`)
	return nil
}

func (s *Store) AppendNodeError(ctx context.Context, nodeID int64, errMsg string) error {
	node, err := s.GetNodeByID(ctx, nodeID)
	if err != nil {
		return err
	}
	logs := append(node.ErrorLogs, fmt.Sprintf("[%s] %s", time.Now().UTC().Format("15:04:05"), errMsg))
	if len(logs) > 20 {
		logs = logs[len(logs)-20:]
	}
	raw, _ := json.Marshal(logs)
	_, err = s.db.ExecContext(ctx, "UPDATE nodes SET last_error = ?, error_log_json = ? WHERE id = ?", errMsg, string(raw), nodeID)
	return err
}

func (s *Store) SetNodeStatus(ctx context.Context, nodeID int64, status string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE nodes SET status = ? WHERE id = ?", status, nodeID)
	return err
}

func (s *Store) MarkStaleNodesOffline(ctx context.Context, timeout time.Duration) (int64, error) {
	cutoff := time.Now().UTC().Add(-timeout).Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx, `
		UPDATE nodes
		SET status = 'offline', active_clients = 0
		WHERE status = 'online' AND (last_seen IS NULL OR last_seen < ?)
	`, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) DeleteNode(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM nodes WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete node: %w", err)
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

func (s *Store) ListTrafficTimeline(ctx context.Context, limit int) ([]models.TrafficPoint, error) {
	if limit <= 0 || limit > 200 {
		limit = 30
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT recorded_at, SUM(rx_bytes), SUM(tx_bytes), SUM(online_clients)
		FROM traffic_history
		GROUP BY recorded_at
		ORDER BY recorded_at DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	points := make([]models.TrafficPoint, 0)
	for rows.Next() {
		var p models.TrafficPoint
		if err := rows.Scan(&p.Timestamp, &p.RxBytes, &p.TxBytes, &p.OnlineClients); err != nil {
			return nil, err
		}
		points = append(points, p)
	}
	for i, j := 0, len(points)-1; i < j; i, j = i+1, j-1 {
		points[i], points[j] = points[j], points[i]
	}
	return points, rows.Err()
}

const nodeSelectQuery = `
	SELECT
		n.id, n.node_uuid, n.name, n.host, n.node_role, n.agent_version, n.cert_fingerprint, n.status,
		n.cpu_usage, n.ram_usage, n.disk_usage, n.net_rx_rate, n.net_tx_rate,
		n.active_clients,
		(SELECT COUNT(1) FROM tunnels t WHERE (t.iran_node_id = n.id OR t.foreign_node_id = n.id) AND t.enabled = 1),
		n.engine_status_json,
		n.last_error, n.error_log_json, n.last_seen, n.created_at
	FROM nodes n
`

func scanNode(scanner rowScanner) (*models.Node, error) {
	var n models.Node
	var engJSON string
	var errLogJSON string
	var lastSeenRaw sql.NullString
	var createdRaw string
	err := scanner.Scan(
		&n.ID, &n.NodeUUID, &n.Name, &n.Host, &n.NodeRole, &n.AgentVersion, &n.CertFingerprint, &n.Status,
		&n.CPUUsage, &n.RAMUsage, &n.DiskUsage, &n.NetRxRate, &n.NetTxRate,
		&n.ActiveClients, &n.ActiveTunnels, &engJSON, &n.LastError, &errLogJSON, &lastSeenRaw, &createdRaw,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scan node: %w", err)
	}
	n.CreatedAt = parseSQLiteTime(createdRaw)
	if lastSeenRaw.Valid && lastSeenRaw.String != "" {
		t := parseSQLiteTime(lastSeenRaw.String)
		if !t.IsZero() {
			n.LastSeen = &t
		}
	}
	if engJSON != "" {
		_ = json.Unmarshal([]byte(engJSON), &n.EngineStatus)
	}
	if errLogJSON != "" {
		_ = json.Unmarshal([]byte(errLogJSON), &n.ErrorLogs)
	}
	if n.ErrorLogs == nil {
		n.ErrorLogs = []string{}
	}
	return &n, nil
}
