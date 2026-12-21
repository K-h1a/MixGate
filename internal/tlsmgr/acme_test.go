package tlsmgr

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"mixgate/internal/crypto"
	"mixgate/internal/database"
)

func TestProactiveACMEHTTP01Flow(t *testing.T) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "MixGate Mock Let's Encrypt CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	webroot := t.TempDir()
	token := "mixgate-test-http01-token-xyz"
	var mu sync.Mutex
	challengeValidated := false
	var issuedCertDER []byte

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce-12345")
		switch r.URL.Path {
		case "/directory":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"newNonce":   srv.URL + "/nonce",
				"newAccount": srv.URL + "/account",
				"newOrder":   srv.URL + "/order",
			})
		case "/nonce":
			w.WriteHeader(http.StatusOK)
		case "/account":
			w.Header().Set("Location", srv.URL+"/account/1")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid"})
		case "/order":
			w.Header().Set("Location", srv.URL+"/order/1")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":         "pending",
				"authorizations": []string{srv.URL + "/authz/1"},
				"finalize":       srv.URL + "/order/1/finalize",
			})
		case "/authz/1":
			mu.Lock()
			ok := challengeValidated
			mu.Unlock()
			status := "pending"
			if ok {
				status = "valid"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": status,
				"identifier": map[string]string{
					"type":  "dns",
					"value": "panel.mixgate.test",
				},
				"challenges": []map[string]any{
					{
						"type":   "http-01",
						"url":    srv.URL + "/chal/1",
						"token":  token,
						"status": status,
					},
				},
			})
		case "/chal/1":
			tokenFile := filepath.Join(webroot, ".well-known", "acme-challenge", token)
			raw, readErr := os.ReadFile(tokenFile)
			if readErr != nil || !strings.HasPrefix(string(raw), token+".") {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"detail": "http-01 challenge file missing or invalid"})
				return
			}
			mu.Lock()
			challengeValidated = true
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":   "http-01",
				"url":    srv.URL + "/chal/1",
				"token":  token,
				"status": "valid",
			})
		case "/order/1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":         "ready",
				"authorizations": []string{srv.URL + "/authz/1"},
				"finalize":       srv.URL + "/order/1/finalize",
				"certificate":    srv.URL + "/cert/1",
			})
		case "/order/1/finalize":
			var jws struct {
				Payload string `json:"payload"`
			}
			_ = json.NewDecoder(r.Body).Decode(&jws)
			payloadBytes, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
			var req struct {
				CSR string `json:"csr"`
			}
			_ = json.Unmarshal(payloadBytes, &req)
			csrDER, _ := base64.RawURLEncoding.DecodeString(req.CSR)
			csr, cErr := x509.ParseCertificateRequest(csrDER)
			if cErr != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			leafTmpl := &x509.Certificate{
				SerialNumber: big.NewInt(42),
				Subject:      pkix.Name{CommonName: csr.Subject.CommonName},
				DNSNames:     csr.DNSNames,
				NotBefore:    time.Now().Add(-time.Hour),
				NotAfter:     time.Now().Add(90 * 24 * time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			der, _ := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caKey)
			mu.Lock()
			issuedCertDER = der
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":      "valid",
				"certificate": srv.URL + "/cert/1",
			})
		case "/cert/1":
			mu.Lock()
			der := issuedCertDER
			mu.Unlock()
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: der})
			_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: caDER})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dataDir := t.TempDir()
	keyHex := strings.Repeat("a", 64)
	masterKey, _ := crypto.LoadOrCreateMasterKey(keyHex, "")
	enc, _ := crypto.NewEncryptor(masterKey)
	store, err := database.Open(filepath.Join(dataDir, "test.db"), enc)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	mgr := New(store, dataDir)
	mgr.webrootDir = webroot
	mgr.issuer.WebrootDir = webroot
	mgr.issuer.DirectoryURL = srv.URL + "/directory"
	mgr.issuer.HTTPClient = srv.Client()

	ctx := context.Background()
	_ = store.SetSetting(ctx, keyPanelDomain, "panel.mixgate.test", false)
	_ = store.SetSetting(ctx, keyACMEEmail, "admin@mixgate.test", false)
	_ = store.SetSetting(ctx, keyMode, ModeACME, false)

	issued, err := mgr.issuer.IssueDomain(ctx, "panel.mixgate.test", "admin@mixgate.test")
	if err != nil {
		t.Fatalf("IssueDomain failed: %v", err)
	}
	if issued.Issuer != "MixGate Mock Let's Encrypt CA" {
		t.Fatalf("unexpected issuer: %q", issued.Issuer)
	}
	if issued.DaysLeft < 85 {
		t.Fatalf("expected ~90 days left, got %d", issued.DaysLeft)
	}
	if _, err := os.Stat(filepath.Join(mgr.CertsDir(), "account.key")); err != nil {
		t.Fatalf("expected persistent account.key: %v", err)
	}

	statuses := mgr.Status(ctx)
	if len(statuses) != 1 {
		t.Fatalf("expected 1 cert status, got %d", len(statuses))
	}
	if statuses[0].Error != "" || !statuses[0].Active {
		t.Fatalf("expected active cert with no error, got %+v", statuses[0])
	}
	if mgr.issuer.NeedsRenewal("panel.mixgate.test") {
		t.Fatal("freshly issued 90-day cert should not need renewal")
	}
}
