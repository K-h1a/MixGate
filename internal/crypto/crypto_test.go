package crypto

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestArgon2idHashAndVerify(t *testing.T) {
	password := "S3cur3!MixGate#2026"
	hash, err := HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("unexpected hash prefix: %s", hash)
	}

	ok, err := VerifyPassword(password, hash)
	if err != nil || !ok {
		t.Fatalf("VerifyPassword expected true, got ok=%v err=%v", ok, err)
	}

	ok, err = VerifyPassword("wrong-password", hash)
	if err != nil || ok {
		t.Fatalf("VerifyPassword expected false for wrong password, got ok=%v err=%v", ok, err)
	}

	if _, err := HashPassword("short"); err == nil {
		t.Fatal("expected error for short password")
	}
}

func TestAES256GCMEncryptDecrypt(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "master.key")
	key, err := LoadOrCreateMasterKey("", keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey failed: %v", err)
	}
	if len(key) != 32 {
		t.Fatalf("expected 32-byte key, got %d", len(key))
	}

	reloaded, err := LoadOrCreateMasterKey("", keyPath)
	if err != nil {
		t.Fatalf("reload master key failed: %v", err)
	}
	if string(reloaded) != string(key) {
		t.Fatal("reloaded master key mismatch")
	}

	enc, err := NewEncryptor(key)
	if err != nil {
		t.Fatalf("NewEncryptor failed: %v", err)
	}

	secret := "wireguard-private-key-material-sensitive"
	c1, err := enc.Encrypt(secret)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	c2, err := enc.Encrypt(secret)
	if err != nil {
		t.Fatalf("second Encrypt failed: %v", err)
	}
	if c1 == c2 {
		t.Fatal("expected unique nonces for identical plaintexts")
	}

	plain, err := enc.Decrypt(c1)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if plain != secret {
		t.Fatalf("expected %q, got %q", secret, plain)
	}

	tampered := c1[:len(c1)-2] + "AA"
	if _, err := enc.Decrypt(tampered); err == nil {
		t.Fatal("expected authentication error on tampered ciphertext")
	}
}

func TestRandomGenerators(t *testing.T) {
	tok, err := RandomTokenHex(16)
	if err != nil || len(tok) != 32 {
		t.Fatalf("RandomTokenHex failed: len=%d err=%v", len(tok), err)
	}
	pwd, err := RandomPassword(18)
	if err != nil || len(pwd) != 18 {
		t.Fatalf("RandomPassword failed: len=%d err=%v", len(pwd), err)
	}
	sum := SHA256Hex("mixgate")
	if len(sum) != 64 {
		t.Fatalf("expected 64-char sha256 hex, got %d", len(sum))
	}
}
