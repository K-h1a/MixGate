package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mixgate/internal/auth"
	"mixgate/internal/integrations/mixgatefed"
)

type repeatingReader struct {
	remaining int64
	b         byte
}

func (r *repeatingReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if int64(n) > r.remaining {
		n = int(r.remaining)
	}
	for i := 0; i < n; i++ {
		p[i] = r.b
	}
	r.remaining -= int64(n)
	return n, nil
}

func newOversizedMultipartBody(fieldName, filename string, payloadBytes int64) (io.Reader, string) {
	boundary := "MixGateAuditBoundary123456"
	prefix := fmt.Sprintf("--%s\r\nContent-Disposition: form-data; name=%q; filename=%q\r\nContent-Type: application/octet-stream\r\n\r\n", boundary, fieldName, filename)
	suffix := fmt.Sprintf("\r\n--%s--\r\n", boundary)
	reader := io.MultiReader(
		strings.NewReader(prefix),
		&repeatingReader{remaining: payloadBytes, b: 'A'},
		strings.NewReader(suffix),
	)
	return reader, "multipart/form-data; boundary=" + boundary
}

func TestSecurityUploadLimitsReturn413(t *testing.T) {
	_, _, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")

	cases := []struct {
		name     string
		path     string
		filename string
		size     int64
	}{
		{
			name:     "sub-template exceeds 512 KiB",
			path:     superPath + "/api/settings/sub-template",
			filename: "oversized.html",
			size:     (512 << 10) + 4096,
		},
		{
			name:     "backup restore exceeds 64 MiB",
			path:     superPath + "/api/settings/backup/restore",
			filename: "oversized.mgbak",
			size:     (64 << 20) + 4096,
		},
		{
			name:     "migration preview exceeds 128 MiB",
			path:     superPath + "/api/migration/preview",
			filename: "oversized.db",
			size:     (128 << 20) + 4096,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, contentType := newOversizedMultipartBody("file", tc.filename, tc.size)
			req := httptest.NewRequest(http.MethodPost, tc.path, body)
			req.Header.Set("Content-Type", contentType)
			req.Header.Set(auth.CSRFHeaderName, csrf)
			for _, c := range cookies {
				req.AddCookie(c)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("%s: expected 413 Payload Too Large, got %d (%s)", tc.name, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestSecuritySubTemplateRejectsTraversalAndBinary(t *testing.T) {
	_, _, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	part, err := mw.CreateFormFile("file", "../../etc/passwd")
	if err != nil {
		t.Fatalf("create form file: %v", err)
	}
	_, _ = part.Write([]byte("<html><body>hello</body></html>"))
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, superPath+"/api/settings/sub-template", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set(auth.CSRFHeaderName, csrf)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected non-.html traversal filename to be rejected with 400, got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestSecurityFederationRequiresHTTPSAndStrictTLS(t *testing.T) {
	if _, err := mixgatefed.NewClient(mixgatefed.Config{
		BaseURL:       "http://remote.example.com:2053",
		FederationKey: "mgfed_test",
	}); err == nil {
		t.Fatal("expected mixgatefed.NewClient to reject plain http:// in production")
	}

	if _, err := mixgatefed.NewClient(mixgatefed.Config{
		BaseURL:       "https://remote.example.com:2053",
		FederationKey: "mgfed_test",
		TLSMode:       "skip",
	}); err == nil {
		t.Fatal("expected mixgatefed.NewClient to reject tls_mode=skip")
	}

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"0.7.0","permission_level":"read_only","nodes":[]}`))
	}))
	defer tlsSrv.Close()

	unpinnedClient, err := mixgatefed.NewClient(mixgatefed.Config{
		BaseURL:              tlsSrv.URL,
		FederationKey:        "mgfed_test",
		TLSMode:              "verify",
		AllowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatalf("new verify client: %v", err)
	}
	if _, err := unpinnedClient.GetStatus(context.Background()); err == nil {
		t.Fatal("expected untrusted self-signed cert to fail verify mode")
	}

	badPinClient, err := mixgatefed.NewClient(mixgatefed.Config{
		BaseURL:              tlsSrv.URL,
		FederationKey:        "mgfed_test",
		TLSMode:              "pin",
		PinnedSHA256:         strings.Repeat("a", 64),
		AllowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatalf("new bad pin client: %v", err)
	}
	if _, err := badPinClient.GetStatus(context.Background()); err == nil {
		t.Fatal("expected mismatched SHA-256 pin to reject MITM/wrong cert")
	}

	sum := sha256.Sum256(tlsSrv.Certificate().Raw)
	validPin := hex.EncodeToString(sum[:])
	goodPinClient, err := mixgatefed.NewClient(mixgatefed.Config{
		BaseURL:              tlsSrv.URL,
		FederationKey:        "mgfed_test",
		TLSCertFingerprint:   validPin,
		AllowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatalf("new valid pin client: %v", err)
	}
	if st, err := goodPinClient.GetStatus(context.Background()); err != nil || st.Version != "0.7.0" {
		t.Fatalf("expected pinned cert federation call to succeed, got st=%+v err=%v", st, err)
	}
}

func TestSecurityAuthCookiesAutoSecureOverHTTPS(t *testing.T) {
	_, _, handler, superPath, _ := setupPhase2Server(t)

	body := strings.NewReader(`{"username":"super","password":"SuperPass123!"}`)
	req := httptest.NewRequest(http.MethodPost, superPath+"/api/auth/login", body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}
	foundSession := false
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			foundSession = true
			if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode {
				t.Fatalf("expected session cookie HttpOnly=true Secure=true SameSite=Strict over HTTPS, got %+v", c)
			}
		}
	}
	if !foundSession {
		t.Fatal("expected mg_session cookie on login")
	}
}

func TestSecurityAuthRateLimiterBoundedMemory(t *testing.T) {
	const capLimit = 40
	now := time.Unix(1735689600, 0).UTC()
	rl := auth.NewRateLimiter(5, time.Minute, 5*time.Minute)
	rl.SetMaxRecords(capLimit)
	rl.SetClock(func() time.Time { return now })

	for i := 0; i < capLimit*2+20; i++ {
		rl.RecordFailure(fmt.Sprintf("203.0.113.%d", i))
		now = now.Add(5 * time.Millisecond)
		if rl.Len() > capLimit {
			t.Fatalf("auth RateLimiter exceeded maxRecords=%d: got %d", capLimit, rl.Len())
		}
	}

	now = now.Add(10 * time.Minute)
	rl.IsBlocked("203.0.113.1")
	if rl.Len() != 0 {
		t.Fatalf("expected expired auth RateLimiter entries purged, got %d", rl.Len())
	}
}
