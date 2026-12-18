package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"mixgate/internal/models"
)

func (s *Store) InsertAuditLog(ctx context.Context, adminID *int64, action, targetType, targetID, ipAddress string, details any) error {
	detailsStr := "{}"
	if details != nil {
		if b, err := json.Marshal(details); err == nil {
			detailsStr = string(b)
		}
	}
	var adminVal any
	if adminID != nil {
		adminVal = *adminID
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO audit_logs (admin_id, action, target_type, target_id, ip_address, details_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, adminVal, action, targetType, targetID, ipAddress, detailsStr, time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("insert audit log: %w", err)
	}
	return nil
}

func (s *Store) ListAuditLogs(ctx context.Context, limit int, offset int) ([]models.AuditLog, int64, error) {
	return s.SearchAuditLogs(ctx, "", limit, offset)
}

func (s *Store) SearchAuditLogs(ctx context.Context, search string, limit int, offset int) ([]models.AuditLog, int64, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}

	where := ""
	countArgs := []any{}
	if q := strings.ToLower(strings.TrimSpace(search)); q != "" {
		pat := "%" + q + "%"
		where = " WHERE LOWER(l.action) LIKE ? OR LOWER(l.target_type) LIKE ? OR LOWER(l.target_id) LIKE ? OR LOWER(l.ip_address) LIKE ? OR LOWER(COALESCE(a.username, 'system')) LIKE ?"
		countArgs = append(countArgs, pat, pat, pat, pat, pat)
	}

	var total int64
	countQuery := "SELECT COUNT(1) FROM audit_logs l LEFT JOIN admins a ON a.id = l.admin_id" + where
	if err := s.db.QueryRowContext(ctx, countQuery, countArgs...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count audit logs: %w", err)
	}

	listArgs := append(append([]any{}, countArgs...), limit, offset)
	rows, err := s.db.QueryContext(ctx, `
		SELECT l.id, l.admin_id, COALESCE(a.username, 'system'), l.action,
			l.target_type, l.target_id, l.ip_address, l.details_json, l.created_at
		FROM audit_logs l
		LEFT JOIN admins a ON a.id = l.admin_id`+where+`
		ORDER BY l.id DESC
		LIMIT ? OFFSET ?
	`, listArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("list audit logs: %w", err)
	}
	defer rows.Close()

	logs := make([]models.AuditLog, 0)
	for rows.Next() {
		var item models.AuditLog
		var adminID sql.NullInt64
		var createdRaw string
		if err := rows.Scan(
			&item.ID, &adminID, &item.AdminName, &item.Action,
			&item.TargetType, &item.TargetID, &item.IPAddress, &item.DetailsJSON, &createdRaw,
		); err != nil {
			return nil, 0, fmt.Errorf("scan audit log: %w", err)
		}
		if adminID.Valid {
			v := adminID.Int64
			item.AdminID = &v
		}
		item.CreatedAt = parseSQLiteTime(createdRaw)
		logs = append(logs, item)
	}
	return logs, total, rows.Err()
}
