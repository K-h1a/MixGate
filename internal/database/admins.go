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

var ErrNotFound = errors.New("record not found")

func (s *Store) CountAdmins(ctx context.Context) (int64, error) {
	var count int64
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(1) FROM admins").Scan(&count)
	return count, err
}

func (s *Store) CreateAdmin(ctx context.Context, admin *models.Admin) (int64, error) {
	permBytes, err := json.Marshal(admin.Permissions)
	if err != nil {
		return 0, fmt.Errorf("marshal permissions: %w", err)
	}
	enabledInt := boolToInt(admin.Enabled)
	totpEnabledInt := boolToInt(admin.TOTPEnabled)

	var expiresVal any
	if admin.ExpiresAt != nil {
		expiresVal = admin.ExpiresAt.UTC().Format(time.RFC3339)
	}

	res, err := s.db.ExecContext(ctx, `
		INSERT INTO admins (
			username, password_hash, role, custom_path, totp_secret_enc, totp_enabled,
			permissions_json, traffic_limit_bytes, traffic_used_bytes, max_clients,
			expires_at, enabled
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		admin.Username,
		admin.PasswordHash,
		admin.Role,
		admin.CustomPath,
		admin.TOTPSecretEnc,
		totpEnabledInt,
		string(permBytes),
		admin.TrafficLimitBytes,
		admin.TrafficUsedBytes,
		admin.MaxClients,
		expiresVal,
		enabledInt,
	)
	if err != nil {
		return 0, fmt.Errorf("insert admin: %w", err)
	}
	return res.LastInsertId()
}

func (s *Store) GetAdminByID(ctx context.Context, id int64) (*models.Admin, error) {
	row := s.db.QueryRowContext(ctx, adminSelectQuery+" WHERE a.id = ?", id)
	return scanAdmin(row)
}

func (s *Store) GetAdminByCustomPath(ctx context.Context, customPath string) (*models.Admin, error) {
	row := s.db.QueryRowContext(ctx, adminSelectQuery+" WHERE a.custom_path = ?", customPath)
	return scanAdmin(row)
}

func (s *Store) GetAdminByUsername(ctx context.Context, username string) (*models.Admin, error) {
	row := s.db.QueryRowContext(ctx, adminSelectQuery+" WHERE a.username = ?", username)
	return scanAdmin(row)
}

func (s *Store) ListAdmins(ctx context.Context) ([]models.Admin, error) {
	rows, err := s.db.QueryContext(ctx, adminSelectQuery+" ORDER BY a.id ASC")
	if err != nil {
		return nil, fmt.Errorf("list admins: %w", err)
	}
	defer rows.Close()

	admins := make([]models.Admin, 0)
	for rows.Next() {
		a, err := scanAdmin(rows)
		if err != nil {
			return nil, err
		}
		admins = append(admins, *a)
	}
	return admins, rows.Err()
}

func (s *Store) UpdateAdmin(ctx context.Context, admin *models.Admin) error {
	permBytes, err := json.Marshal(admin.Permissions)
	if err != nil {
		return fmt.Errorf("marshal permissions: %w", err)
	}
	var expiresVal any
	if admin.ExpiresAt != nil {
		expiresVal = admin.ExpiresAt.UTC().Format(time.RFC3339)
	}

	res, err := s.db.ExecContext(ctx, `
		UPDATE admins
		SET username = ?, custom_path = ?, permissions_json = ?,
			traffic_limit_bytes = ?, max_clients = ?, expires_at = ?, enabled = ?
		WHERE id = ?
	`,
		admin.Username,
		admin.CustomPath,
		string(permBytes),
		admin.TrafficLimitBytes,
		admin.MaxClients,
		expiresVal,
		boolToInt(admin.Enabled),
		admin.ID,
	)
	if err != nil {
		return fmt.Errorf("update admin: %w", err)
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

func (s *Store) UpdateAdminPassword(ctx context.Context, id int64, passwordHash string) error {
	res, err := s.db.ExecContext(ctx, "UPDATE admins SET password_hash = ? WHERE id = ?", passwordHash, id)
	if err != nil {
		return fmt.Errorf("update admin password: %w", err)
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

func (s *Store) UpdateAdminTOTP(ctx context.Context, id int64, secretEnc string, enabled bool) error {
	res, err := s.db.ExecContext(ctx, "UPDATE admins SET totp_secret_enc = ?, totp_enabled = ? WHERE id = ?",
		secretEnc, boolToInt(enabled), id)
	if err != nil {
		return fmt.Errorf("update admin totp: %w", err)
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

func (s *Store) DeleteAdmin(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM admins WHERE id = ? AND role != ?", id, models.RoleSuperAdmin)
	if err != nil {
		return fmt.Errorf("delete admin: %w", err)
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

const adminSelectQuery = `
	SELECT
		a.id, a.username, a.password_hash, a.role, a.custom_path,
		a.totp_secret_enc, a.totp_enabled, a.permissions_json,
		a.traffic_limit_bytes, a.traffic_used_bytes, a.max_clients,
		a.expires_at, a.enabled, a.created_at,
		(SELECT COUNT(1) FROM clients c WHERE c.admin_id = a.id AND c.deleted_at IS NULL) AS client_count
	FROM admins a
`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanAdmin(scanner rowScanner) (*models.Admin, error) {
	var a models.Admin
	var totpEnabled int
	var enabled int
	var expiresRaw sql.NullString
	var createdRaw string

	err := scanner.Scan(
		&a.ID, &a.Username, &a.PasswordHash, &a.Role, &a.CustomPath,
		&a.TOTPSecretEnc, &totpEnabled, &a.PermissionsJSON,
		&a.TrafficLimitBytes, &a.TrafficUsedBytes, &a.MaxClients,
		&expiresRaw, &enabled, &createdRaw, &a.ClientCount,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scan admin: %w", err)
	}

	a.TOTPEnabled = totpEnabled == 1
	a.Enabled = enabled == 1
	a.CreatedAt = parseSQLiteTime(createdRaw)
	if expiresRaw.Valid && expiresRaw.String != "" {
		t := parseSQLiteTime(expiresRaw.String)
		if !t.IsZero() {
			a.ExpiresAt = &t
		}
	}
	if a.PermissionsJSON != "" {
		_ = json.Unmarshal([]byte(a.PermissionsJSON), &a.Permissions)
	}
	if a.Permissions.AllowedNodes == nil {
		a.Permissions.AllowedNodes = []int64{}
	}
	if a.Permissions.AllowedInbounds == nil {
		a.Permissions.AllowedInbounds = []int64{}
	}
	return &a, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func parseSQLiteTime(raw string) time.Time {
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05Z",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
