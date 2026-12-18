package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"mixgate/internal/models"
)

func marshalStringList(values []string) string {
	if values == nil {
		values = []string{}
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

func unmarshalStringList(raw string) []string {
	out := []string{}
	if strings.TrimSpace(raw) == "" {
		return out
	}
	_ = json.Unmarshal([]byte(raw), &out)
	if out == nil {
		return []string{}
	}
	return out
}

func nullableTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC().Format(time.RFC3339)
}

func optionalTime(raw sql.NullString) *time.Time {
	if !raw.Valid || raw.String == "" {
		return nil
	}
	t := parseSQLiteTime(raw.String)
	if t.IsZero() {
		return nil
	}
	return &t
}

const apiKeySelect = `
	SELECT k.id, k.admin_id, COALESCE(a.username, ''), k.name, k.key_hash, k.key_prefix, k.scopes_json,
		k.rate_limit_rpm, k.enabled, k.last_used_at, k.expires_at, k.created_at
	FROM api_keys k
	LEFT JOIN admins a ON a.id = k.admin_id
`

func scanAPIKey(scanner rowScanner) (*models.APIKey, error) {
	var k models.APIKey
	var scopesRaw, createdRaw string
	var enabled int
	var lastUsed, expires sql.NullString
	err := scanner.Scan(&k.ID, &k.AdminID, &k.AdminName, &k.Name, &k.KeyHash, &k.KeyPrefix, &scopesRaw,
		&k.RateLimitRPM, &enabled, &lastUsed, &expires, &createdRaw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scan api key: %w", err)
	}
	k.Scopes = unmarshalStringList(scopesRaw)
	k.Enabled = enabled == 1
	k.LastUsedAt = optionalTime(lastUsed)
	k.ExpiresAt = optionalTime(expires)
	k.CreatedAt = parseSQLiteTime(createdRaw)
	return &k, nil
}

func (s *Store) CreateAPIKey(ctx context.Context, k *models.APIKey) (int64, error) {
	rpm := k.RateLimitRPM
	if rpm <= 0 {
		rpm = 120
	}
	id, err := s.insertID(ctx, `
		INSERT INTO api_keys (admin_id, name, key_hash, key_prefix, scopes_json, rate_limit_rpm, enabled, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, k.AdminID, k.Name, k.KeyHash, k.KeyPrefix, marshalStringList(k.Scopes), rpm, boolToInt(k.Enabled), nullableTime(k.ExpiresAt))
	if err != nil {
		return 0, fmt.Errorf("insert api key: %w", err)
	}
	return id, nil
}

func (s *Store) GetAPIKeyByHash(ctx context.Context, hash string) (*models.APIKey, error) {
	return scanAPIKey(s.queryRow(ctx, apiKeySelect+" WHERE k.key_hash = ?", hash))
}

func (s *Store) GetAPIKeyByID(ctx context.Context, id int64) (*models.APIKey, error) {
	return scanAPIKey(s.queryRow(ctx, apiKeySelect+" WHERE k.id = ?", id))
}

func (s *Store) ListAPIKeys(ctx context.Context) ([]models.APIKey, error) {
	rows, err := s.query(ctx, apiKeySelect+" ORDER BY k.id DESC")
	if err != nil {
		return nil, fmt.Errorf("list api keys: %w", err)
	}
	defer rows.Close()
	keys := make([]models.APIKey, 0)
	for rows.Next() {
		k, err := scanAPIKey(rows)
		if err != nil {
			return nil, err
		}
		keys = append(keys, *k)
	}
	return keys, rows.Err()
}

func (s *Store) UpdateAPIKey(ctx context.Context, k *models.APIKey) error {
	res, err := s.exec(ctx, `
		UPDATE api_keys SET name = ?, scopes_json = ?, rate_limit_rpm = ?, enabled = ?, expires_at = ?
		WHERE id = ?
	`, k.Name, marshalStringList(k.Scopes), k.RateLimitRPM, boolToInt(k.Enabled), nullableTime(k.ExpiresAt), k.ID)
	if err != nil {
		return fmt.Errorf("update api key: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) TouchAPIKeyUsed(ctx context.Context, id int64) error {
	_, err := s.exec(ctx, "UPDATE api_keys SET last_used_at = ? WHERE id = ?", time.Now().UTC().Format(time.RFC3339), id)
	return err
}

func (s *Store) DeleteAPIKey(ctx context.Context, id int64) error {
	res, err := s.exec(ctx, "DELETE FROM api_keys WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete api key: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

const webhookSelect = `
	SELECT id, name, url, secret_enc, events_json, enabled, last_status_code, last_error, last_triggered_at, created_at
	FROM webhooks
`

func (s *Store) scanWebhook(scanner rowScanner) (*models.Webhook, error) {
	var w models.Webhook
	var eventsRaw, createdRaw string
	var enabled int
	var triggered sql.NullString
	err := scanner.Scan(&w.ID, &w.Name, &w.URL, &w.SecretEnc, &eventsRaw, &enabled, &w.LastStatusCode, &w.LastError, &triggered, &createdRaw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scan webhook: %w", err)
	}
	w.Events = unmarshalStringList(eventsRaw)
	w.Enabled = enabled == 1
	w.LastTriggeredAt = optionalTime(triggered)
	w.CreatedAt = parseSQLiteTime(createdRaw)
	if w.SecretEnc != "" {
		plain, decErr := s.enc.Decrypt(w.SecretEnc)
		if decErr != nil {
			return nil, fmt.Errorf("decrypt webhook secret: %w", decErr)
		}
		w.Secret = plain
	}
	return &w, nil
}

func (s *Store) CreateWebhook(ctx context.Context, w *models.Webhook) (int64, error) {
	secretEnc, err := s.enc.Encrypt(w.Secret)
	if err != nil {
		return 0, fmt.Errorf("encrypt webhook secret: %w", err)
	}
	id, err := s.insertID(ctx, `
		INSERT INTO webhooks (name, url, secret_enc, events_json, enabled) VALUES (?, ?, ?, ?, ?)
	`, w.Name, w.URL, secretEnc, marshalStringList(w.Events), boolToInt(w.Enabled))
	if err != nil {
		return 0, fmt.Errorf("insert webhook: %w", err)
	}
	return id, nil
}

func (s *Store) GetWebhookByID(ctx context.Context, id int64) (*models.Webhook, error) {
	return s.scanWebhook(s.queryRow(ctx, webhookSelect+" WHERE id = ?", id))
}

func (s *Store) ListWebhooks(ctx context.Context) ([]models.Webhook, error) {
	rows, err := s.query(ctx, webhookSelect+" ORDER BY id DESC")
	if err != nil {
		return nil, fmt.Errorf("list webhooks: %w", err)
	}
	defer rows.Close()
	list := make([]models.Webhook, 0)
	for rows.Next() {
		w, err := s.scanWebhook(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *w)
	}
	return list, rows.Err()
}

func (s *Store) ListWebhooksForEvent(ctx context.Context, event string) ([]models.Webhook, error) {
	all, err := s.ListWebhooks(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]models.Webhook, 0, len(all))
	for _, w := range all {
		if !w.Enabled {
			continue
		}
		for _, ev := range w.Events {
			if ev == event || ev == "*" {
				out = append(out, w)
				break
			}
		}
	}
	return out, nil
}

func (s *Store) UpdateWebhook(ctx context.Context, w *models.Webhook) error {
	secretEnc, err := s.enc.Encrypt(w.Secret)
	if err != nil {
		return fmt.Errorf("encrypt webhook secret: %w", err)
	}
	res, err := s.exec(ctx, `
		UPDATE webhooks SET name = ?, url = ?, secret_enc = ?, events_json = ?, enabled = ? WHERE id = ?
	`, w.Name, w.URL, secretEnc, marshalStringList(w.Events), boolToInt(w.Enabled), w.ID)
	if err != nil {
		return fmt.Errorf("update webhook: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) RecordWebhookDelivery(ctx context.Context, id int64, statusCode int, errMsg string) error {
	_, err := s.exec(ctx, `
		UPDATE webhooks SET last_status_code = ?, last_error = ?, last_triggered_at = ? WHERE id = ?
	`, statusCode, errMsg, time.Now().UTC().Format(time.RFC3339), id)
	return err
}

func (s *Store) DeleteWebhook(ctx context.Context, id int64) error {
	res, err := s.exec(ctx, "DELETE FROM webhooks WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete webhook: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) InsertNotificationLog(ctx context.Context, channel, eventType, status, summary, errMsg string) error {
	if len(summary) > 500 {
		summary = summary[:500]
	}
	if len(errMsg) > 500 {
		errMsg = errMsg[:500]
	}
	_, err := s.exec(ctx, `
		INSERT INTO notification_logs (channel, event_type, status, summary, error_message, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, channel, eventType, status, summary, errMsg, time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("insert notification log: %w", err)
	}
	_, _ = s.exec(ctx, `
		DELETE FROM notification_logs WHERE id NOT IN (SELECT id FROM notification_logs ORDER BY id DESC LIMIT 1000)
	`)
	return nil
}

func (s *Store) ListNotificationLogs(ctx context.Context, channel string, limit int) ([]models.NotificationLog, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	query := "SELECT id, channel, event_type, status, summary, error_message, created_at FROM notification_logs"
	args := []any{}
	if channel != "" {
		query += " WHERE channel = ?"
		args = append(args, channel)
	}
	query += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list notification logs: %w", err)
	}
	defer rows.Close()
	logs := make([]models.NotificationLog, 0)
	for rows.Next() {
		var l models.NotificationLog
		var createdRaw string
		if err := rows.Scan(&l.ID, &l.Channel, &l.EventType, &l.Status, &l.Summary, &l.ErrorMessage, &createdRaw); err != nil {
			return nil, err
		}
		l.CreatedAt = parseSQLiteTime(createdRaw)
		logs = append(logs, l)
	}
	return logs, rows.Err()
}

func (s *Store) GetClientBySubToken(ctx context.Context, token string) (*models.Client, error) {
	row := s.queryRow(ctx, clientSelectQuery+" WHERE c.sub_token = ? AND c.deleted_at IS NULL", token)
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

func (s *Store) GetClientByName(ctx context.Context, name string, adminID int64) (*models.Client, error) {
	query := clientSelectQuery + " WHERE LOWER(c.email_or_name) = LOWER(?) AND c.deleted_at IS NULL"
	args := []any{name}
	if adminID > 0 {
		query += " AND c.admin_id = ?"
		args = append(args, adminID)
	}
	query += " ORDER BY c.id ASC LIMIT 1"
	c, err := s.scanClient(s.queryRow(ctx, query, args...))
	if err != nil {
		return nil, err
	}
	slice := []models.Client{*c}
	if hErr := s.hydrateClientsInbounds(ctx, slice); hErr == nil {
		*c = slice[0]
	}
	return c, nil
}

type ReportStats struct {
	NewClients     int64
	ExpiredClients int64
	DeletedClients int64
	TotalTraffic   int64
}

func (s *Store) ReportStatsSince(ctx context.Context, since time.Time) (ReportStats, error) {
	var st ReportStats
	cutoff := since.UTC().Format(time.RFC3339)
	now := time.Now().UTC().Format(time.RFC3339)
	err := s.queryRow(ctx, `
		SELECT
			COALESCE(SUM(CASE WHEN deleted_at IS NULL AND created_at >= ? THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN deleted_at IS NULL AND expiry_time IS NOT NULL AND expiry_time >= ? AND expiry_time <= ? THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN deleted_at IS NOT NULL AND deleted_at >= ? THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(traffic_used_bytes), 0)
		FROM clients
	`, cutoff, cutoff, now, cutoff).Scan(&st.NewClients, &st.ExpiredClients, &st.DeletedClients, &st.TotalTraffic)
	if err != nil {
		return st, fmt.Errorf("report stats: %w", err)
	}
	return st, nil
}

func (s *Store) ListStaleOnlineNodes(ctx context.Context, timeout time.Duration) ([]models.Node, error) {
	cutoff := time.Now().UTC().Add(-timeout).Format(time.RFC3339)
	rows, err := s.query(ctx, nodeSelectQuery+" WHERE n.status = 'online' AND (n.last_seen IS NULL OR n.last_seen < ?)", cutoff)
	if err != nil {
		return nil, err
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

func (s *Store) VacuumInto(ctx context.Context, destPath string) error {
	if strings.ContainsRune(destPath, 0) {
		return errors.New("invalid destination path")
	}
	_ = os.Remove(destPath)
	if s.Engine() == EnginePostgres {
		tmpStore, err := Open(destPath, s.enc)
		if err != nil {
			return fmt.Errorf("create portable sqlite snapshot: %w", err)
		}
		defer tmpStore.Close()
		if _, err := MigrateDatabase(ctx, s, tmpStore); err != nil {
			return fmt.Errorf("export postgres to snapshot: %w", err)
		}
		return nil
	}
	quoted := "'" + strings.ReplaceAll(destPath, "'", "''") + "'"
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO "+quoted); err != nil {
		return fmt.Errorf("vacuum into: %w", err)
	}
	return nil
}

func (s *Store) RestoreFrom(ctx context.Context, srcPath string) error {
	if strings.ContainsRune(srcPath, 0) {
		return errors.New("invalid source path")
	}
	if s.Engine() == EnginePostgres {
		srcStore, err := Open(srcPath, s.enc)
		if err != nil {
			return fmt.Errorf("open restore snapshot: %w", err)
		}
		defer srcStore.Close()
		if _, err := MigrateDatabase(ctx, srcStore, s); err != nil {
			return fmt.Errorf("restore snapshot into postgres: %w", err)
		}
		return nil
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire connection: %w", err)
	}
	defer conn.Close()

	quoted := "'" + strings.ReplaceAll(srcPath, "'", "''") + "'"
	if _, err := conn.ExecContext(ctx, "ATTACH DATABASE "+quoted+" AS restore_src"); err != nil {
		return fmt.Errorf("attach restore source: %w", err)
	}
	detach := func() {
		_, _ = conn.ExecContext(context.Background(), "DETACH DATABASE restore_src")
		_, _ = conn.ExecContext(context.Background(), "PRAGMA foreign_keys=ON")
	}
	defer detach()

	liveTables, err := connTableColumns(ctx, conn, "main")
	if err != nil {
		return err
	}
	srcTables, err := connTableColumns(ctx, conn, "restore_src")
	if err != nil {
		return err
	}

	if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys=OFF"); err != nil {
		return fmt.Errorf("disable foreign keys: %w", err)
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin restore: %w", err)
	}
	for table, liveCols := range liveTables {
		if table == "schema_migrations" {
			continue
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM main."+quoteIdent(table)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("clear table %s: %w", table, err)
		}
		srcCols, ok := srcTables[table]
		if !ok {
			continue
		}
		shared := make([]string, 0, len(liveCols))
		for _, col := range liveCols {
			for _, sc := range srcCols {
				if sc == col {
					shared = append(shared, quoteIdent(col))
					break
				}
			}
		}
		if len(shared) == 0 {
			continue
		}
		colList := strings.Join(shared, ", ")
		stmt := fmt.Sprintf("INSERT INTO main.%s (%s) SELECT %s FROM restore_src.%s", quoteIdent(table), colList, colList, quoteIdent(table))
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("restore table %s: %w", table, err)
		}
	}
	rows, err := tx.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("foreign key check: %w", err)
	}
	violations := rows.Next()
	_ = rows.Close()
	if violations {
		_ = tx.Rollback()
		return errors.New("restored data violates foreign key constraints")
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit restore: %w", err)
	}
	return nil
}

func quoteIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

func connTableColumns(ctx context.Context, conn *sql.Conn, schema string) (map[string][]string, error) {
	rows, err := conn.QueryContext(ctx, "SELECT name FROM "+schema+".sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
	if err != nil {
		return nil, fmt.Errorf("list tables (%s): %w", schema, err)
	}
	names := make([]string, 0)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return nil, err
		}
		names = append(names, name)
	}
	_ = rows.Close()

	result := make(map[string][]string, len(names))
	for _, name := range names {
		colRows, err := conn.QueryContext(ctx, fmt.Sprintf("PRAGMA %s.table_info(%s)", schema, quoteIdent(name)))
		if err != nil {
			return nil, fmt.Errorf("table info %s.%s: %w", schema, name, err)
		}
		cols := make([]string, 0)
		for colRows.Next() {
			var cid, notNull, pk int
			var colName, colType string
			var dflt sql.NullString
			if err := colRows.Scan(&cid, &colName, &colType, &notNull, &dflt, &pk); err != nil {
				_ = colRows.Close()
				return nil, err
			}
			cols = append(cols, colName)
		}
		_ = colRows.Close()
		result[name] = cols
	}
	return result, nil
}
