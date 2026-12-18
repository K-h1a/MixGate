package pki

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"path/filepath"
	"testing"
	"time"

	"mixgate/internal/crypto"
	"mixgate/internal/database"
)

func TestCAEnsurePersistAndSignCSR(t *testing.T) {
	dir := t.TempDir()
	key, err := crypto.LoadOrCreateMasterKey("", filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("master key: %v", err)
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("encryptor: %v", err)
	}
	store, err := database.Open(filepath.Join(dir, "test.db"), enc)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	ca1, err := EnsureCAWithBits(ctx, store, 2048, "127.0.0.1")
	if err != nil {
		t.Fatalf("EnsureCA first call: %v", err)
	}
	ca2, err := EnsureCAWithBits(ctx, store, 2048, "127.0.0.1")
	if err != nil {
		t.Fatalf("EnsureCA second call: %v", err)
	}
	if string(ca1.CertPEM) != string(ca2.CertPEM) {
		t.Fatalf("expected persisted CA cert to match across restarts")
	}

	keyPEM, csrPEM, err := GenerateClientKeyAndCSR("test-node", 2048)
	if err != nil {
		t.Fatalf("GenerateClientKeyAndCSR: %v", err)
	}
	if len(keyPEM) == 0 || len(csrPEM) == 0 {
		t.Fatalf("expected non-empty key and CSR")
	}

	certPEM, fp, err := ca1.SignAgentCSR(csrPEM, "node-uuid-1234", 24*time.Hour)
	if err != nil {
		t.Fatalf("SignAgentCSR: %v", err)
	}
	if len(fp) != 64 {
		t.Fatalf("expected 64-char sha256 fingerprint, got %d", len(fp))
	}

	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatalf("failed to decode signed cert PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse signed cert: %v", err)
	}
	if cert.Subject.CommonName != "node-uuid-1234" {
		t.Fatalf("unexpected CN: %s", cert.Subject.CommonName)
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:     ca1.CertPool(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("verify signed client cert against CA: %v", err)
	}

	if _, _, err := ca1.SignAgentCSR([]byte("not-a-csr"), "node-uuid-1234", time.Hour); err == nil {
		t.Fatalf("expected error for invalid CSR PEM")
	}
}
