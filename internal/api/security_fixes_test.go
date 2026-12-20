package api

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mixgate/internal/agenthub"
	"mixgate/internal/integrations/mixgatefed"
	"mixgate/internal/mixelagent"
	"mixgate/internal/nodeagent"
	"mixgate/internal/pki"
)

func TestSecurityBootstrapHasNoInsecureAndVerifiesMenuChecksum(t *testing.T) {
	srv, store, handler, superPath, _ := setupPhase2Server(t)
	ca, err := pki.EnsureCA(context.Background(), store, srv.cfg.PanelDomain, srv.cfg.PublicIP)
	if err != nil {
		t.Fatalf("EnsureCA: %v", err)
	}
	hub := agenthub.NewHub(store, ca)
	srv.SetControlPlane(ca, hub)

	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	tokRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/nodes/enroll-token", cookies, csrf, map[string]any{
		"node_name":   "sec-node-1",
		"target_type": "node_mix",
	})
	if tokRec.Code != http.StatusCreated && tokRec.Code != http.StatusOK {
		t.Fatalf("create enroll token failed (%d): %s", tokRec.Code, tokRec.Body.String())
	}
	var tokResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokResp)

	req := httptest.NewRequest(http.MethodGet, "/api/bootstrap/node/"+tokResp.Token, nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Host = "panel.example.com"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("bootstrap script failed (%d): %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "--insecure") || strings.Contains(body, " -k ") {
		t.Fatalf("bootstrap script must NOT contain --insecure or -k:\n%s", body)
	}
	if !strings.Contains(body, "--cacert") || !strings.Contains(body, "--ca-cert") || !strings.Contains(body, "BEGIN CERTIFICATE") {
		t.Fatalf("bootstrap script must embed Master CA cert and use --cacert/--ca-cert:\n%s", body)
	}
	if !strings.Contains(body, `grep " ${MENU_SCRIPT}$" checksums.txt | sha256sum -c -`) {
		t.Fatalf("bootstrap script must verify MENU_SCRIPT with sha256sum before install:\n%s", body)
	}
}

func TestSecurityEnrollmentRejectsNonLoopbackHTTPAndUntrustedTLS(t *testing.T) {
	if _, err := nodeagent.Enroll(context.Background(), "http://203.0.113.10:2053", "tok", t.TempDir(), "1.2.3.4", "", ""); err == nil {
		t.Fatal("expected nodeagent.Enroll to reject non-loopback HTTP URL")
	}
	if _, err := mixelagent.Enroll(context.Background(), "http://203.0.113.10:2053", "tok", t.TempDir(), "1.2.3.4", "", ""); err == nil {
		t.Fatal("expected mixelagent.Enroll to reject non-loopback HTTP URL")
	}

	enrollMux := http.NewServeMux()
	enrollMux.HandleFunc("POST /api/enroll", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"node_id":         1,
			"node_uuid":       "uuid-loopback-test",
			"client_cert_pem": "CERT",
			"ca_cert_pem":     "CA",
			"control_port":    9443,
		})
	})

	httpSrv := httptest.NewServer(enrollMux)
	defer httpSrv.Close()
	if _, err := nodeagent.Enroll(context.Background(), httpSrv.URL, "tok", t.TempDir(), "127.0.0.1", "", ""); err != nil {
		t.Fatalf("expected loopback HTTP enrollment to succeed, got: %v", err)
	}

	tlsSrv := httptest.NewTLSServer(enrollMux)
	defer tlsSrv.Close()

	if _, err := nodeagent.Enroll(context.Background(), tlsSrv.URL, "tok", t.TempDir(), "127.0.0.1", "", ""); err == nil {
		t.Fatal("expected untrusted self-signed HTTPS cert to be rejected without pinned CA")
	}

	certDER := tlsSrv.TLS.Certificates[0].Certificate[0]
	leafCert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("parse test tls cert: %v", err)
	}
	caPath := filepath.Join(t.TempDir(), "master-ca.crt")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatalf("write ca file: %v", err)
	}
	pin := pki.CertFingerprint(leafCert)

	if _, err := nodeagent.Enroll(context.Background(), tlsSrv.URL, "tok", t.TempDir(), "127.0.0.1", caPath, pin); err != nil {
		t.Fatalf("expected CA-pinned HTTPS enrollment to succeed for nodeagent, got: %v", err)
	}
	if _, err := mixelagent.Enroll(context.Background(), tlsSrv.URL, "tok", t.TempDir(), "127.0.0.1", caPath, pin); err != nil {
		t.Fatalf("expected CA-pinned HTTPS enrollment to succeed for mixelagent, got: %v", err)
	}
}

func TestSecurityRemotePanelsSuperAdminOnlyAndSSRFProtection(t *testing.T) {
	_, _, handler, superPath, resPath := setupPhase2Server(t)
	superCookies, superCSRF := loginSession(t, handler, superPath, "super", "SuperPass123!")
	resCookies, resCSRF := loginSession(t, handler, resPath, "reseller", "ResellerPass123!")

	resCreate := doAuthedJSON(handler, http.MethodPost, resPath+"/api/node-panels", resCookies, resCSRF, map[string]any{
		"name":       "reseller-panel",
		"panel_type": "mixgate",
		"base_url":   "https://remote.example.com",
		"token":      "fed-key-123",
	})
	if resCreate.Code != http.StatusForbidden {
		t.Fatalf("expected reseller POST /api/node-panels to return 403, got %d (%s)", resCreate.Code, resCreate.Body.String())
	}

	resTest := doAuthedJSON(handler, http.MethodPost, resPath+"/api/node-panels/test", resCookies, resCSRF, map[string]any{
		"panel_type": "mixgate",
		"base_url":   "https://remote.example.com",
		"token":      "fed-key-123",
	})
	if resTest.Code != http.StatusForbidden {
		t.Fatalf("expected reseller POST /api/node-panels/test to return 403, got %d", resTest.Code)
	}

	badURLs := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://[fe80::1]:8080",
		"http://0.0.0.0:2053",
		"file:///etc/passwd",
		"gopher://127.0.0.1:6379/_INFO",
	}
	for _, u := range badURLs {
		rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/node-panels", superCookies, superCSRF, map[string]any{
			"name":       "ssrf-test",
			"panel_type": "mixgate",
			"base_url":   u,
			"token":      "fed-key-123",
		})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected SSRF/invalid URL %q to be rejected with 400, got %d (%s)", u, rec.Code, rec.Body.String())
		}
		if err := mixgatefed.ValidateRemotePanelURL(u); err == nil {
			t.Fatalf("ValidateRemotePanelURL(%q) should have returned an error", u)
		}
	}
}
