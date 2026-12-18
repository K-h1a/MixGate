package backup

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/argon2"

	"mixgate/internal/crypto"
	"mixgate/internal/database"

	_ "modernc.org/sqlite"
)

const (
	magic            = "MGBAK"
	formatVersion    = byte(1)
	modeMasterKey    = byte(0)
	modePassphrase   = byte(1)
	saltLength       = 16
	nonceLength      = 12
	headerLength     = len(magic) + 2 + saltLength + nonceLength
	maxRestoreBytes  = 512 << 20
	keyDerivationTag = "mixgate-backup-v1"
)

var (
	ErrInvalidFormat  = errors.New("not a MixGate backup file")
	ErrDecryptFailed  = errors.New("backup decryption failed: wrong passphrase or tampered file")
	ErrIntegrityCheck = errors.New("restored database failed integrity check")
)

type Result struct {
	Filename string
	Data     []byte
	SHA256   string
	Created  time.Time
}

func deriveKey(enc *crypto.Encryptor, mode byte, passphrase string, salt []byte) ([]byte, error) {
	if mode == modePassphrase {
		if passphrase == "" {
			return nil, errors.New("backup passphrase required")
		}
		return argon2.IDKey([]byte(passphrase), salt, 2, 64*1024, 2, 32), nil
	}
	return enc.DeriveKey(keyDerivationTag, salt)
}

func Seal(enc *crypto.Encryptor, passphrase string, plain []byte) ([]byte, error) {
	mode := modeMasterKey
	if passphrase != "" {
		mode = modePassphrase
	}
	salt := make([]byte, saltLength)
	nonce := make([]byte, nonceLength)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	key, err := deriveKey(enc, mode, passphrase, salt)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	header := make([]byte, 0, headerLength)
	header = append(header, []byte(magic)...)
	header = append(header, formatVersion, mode)
	header = append(header, salt...)
	header = append(header, nonce...)
	sealed := gcm.Seal(nil, nonce, plain, header[:len(magic)+2+saltLength])
	return append(header, sealed...), nil
}

func Open(enc *crypto.Encryptor, passphrase string, data []byte) ([]byte, error) {
	if len(data) < headerLength+16 || string(data[:len(magic)]) != magic {
		return nil, ErrInvalidFormat
	}
	if data[len(magic)] != formatVersion {
		return nil, fmt.Errorf("unsupported backup version %d", data[len(magic)])
	}
	mode := data[len(magic)+1]
	if mode != modeMasterKey && mode != modePassphrase {
		return nil, ErrInvalidFormat
	}
	saltStart := len(magic) + 2
	salt := data[saltStart : saltStart+saltLength]
	nonce := data[saltStart+saltLength : headerLength]
	key, err := deriveKey(enc, mode, passphrase, salt)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, data[headerLength:], data[:saltStart+saltLength])
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plain, nil
}

func Create(ctx context.Context, store *database.Store, passphrase string) (*Result, error) {
	dir, err := os.MkdirTemp("", "mgbak-")
	if err != nil {
		return nil, fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(dir)

	snapshot := filepath.Join(dir, "snapshot.db")
	if err := store.VacuumInto(ctx, snapshot); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(snapshot)
	if err != nil {
		return nil, fmt.Errorf("read snapshot: %w", err)
	}

	var zipped bytes.Buffer
	gz := gzip.NewWriter(&zipped)
	if _, err := gz.Write(raw); err != nil {
		return nil, fmt.Errorf("compress snapshot: %w", err)
	}
	if err := gz.Close(); err != nil {
		return nil, fmt.Errorf("finalize compression: %w", err)
	}

	sealed, err := Seal(store.Encryptor(), passphrase, zipped.Bytes())
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(sealed)
	now := time.Now().UTC()
	return &Result{
		Filename: fmt.Sprintf("mixgate-%s.mgbak", now.Format("20060102-150405")),
		Data:     sealed,
		SHA256:   hex.EncodeToString(sum[:]),
		Created:  now,
	}, nil
}

func Restore(ctx context.Context, store *database.Store, passphrase string, data []byte) error {
	zipped, err := Open(store.Encryptor(), passphrase, data)
	if err != nil {
		return err
	}
	gz, err := gzip.NewReader(bytes.NewReader(zipped))
	if err != nil {
		return fmt.Errorf("decompress backup: %w", err)
	}
	raw, err := io.ReadAll(io.LimitReader(gz, maxRestoreBytes))
	if err != nil {
		return fmt.Errorf("decompress backup: %w", err)
	}

	dir, err := os.MkdirTemp("", "mgrestore-")
	if err != nil {
		return fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(dir)
	candidate := filepath.Join(dir, "candidate.db")
	if err := os.WriteFile(candidate, raw, 0o600); err != nil {
		return fmt.Errorf("write candidate: %w", err)
	}

	if err := verifyIntegrity(ctx, candidate); err != nil {
		return err
	}
	return store.RestoreFrom(ctx, candidate)
}

func verifyIntegrity(ctx context.Context, path string) error {
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?mode=ro")
	if err != nil {
		return fmt.Errorf("open candidate: %w", err)
	}
	defer db.Close()
	var result string
	if err := db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&result); err != nil {
		return fmt.Errorf("%w: %v", ErrIntegrityCheck, err)
	}
	if result != "ok" {
		return fmt.Errorf("%w: %s", ErrIntegrityCheck, result)
	}
	var hasAdmins int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = 'admins'").Scan(&hasAdmins); err != nil || hasAdmins == 0 {
		return fmt.Errorf("%w: missing core tables", ErrIntegrityCheck)
	}
	return nil
}
