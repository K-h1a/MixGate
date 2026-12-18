package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

func (s *Store) SetSetting(ctx context.Context, key string, value string, isSecret bool) error {
	storedVal := value
	if isSecret && value != "" {
		encVal, err := s.enc.Encrypt(value)
		if err != nil {
			return fmt.Errorf("encrypt setting %s: %w", key, err)
		}
		storedVal = encVal
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO settings (key, value_enc, is_secret, updated_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET
			value_enc = excluded.value_enc,
			is_secret = excluded.is_secret,
			updated_at = excluded.updated_at
	`, key, storedVal, boolToInt(isSecret), time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("upsert setting %s: %w", key, err)
	}
	return nil
}

func (s *Store) GetSetting(ctx context.Context, key string) (string, bool, error) {
	var valueEnc string
	var isSecret int
	err := s.db.QueryRowContext(ctx, "SELECT value_enc, is_secret FROM settings WHERE key = ?", key).Scan(&valueEnc, &isSecret)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", false, ErrNotFound
		}
		return "", false, fmt.Errorf("get setting %s: %w", key, err)
	}
	if isSecret == 1 && valueEnc != "" {
		plain, decErr := s.enc.Decrypt(valueEnc)
		if decErr != nil {
			return "", true, fmt.Errorf("decrypt setting %s: %w", key, decErr)
		}
		return plain, true, nil
	}
	return valueEnc, isSecret == 1, nil
}

func (s *Store) GetSettingOrDefault(ctx context.Context, key string, fallback string) string {
	val, _, err := s.GetSetting(ctx, key)
	if err != nil {
		return fallback
	}
	return val
}
