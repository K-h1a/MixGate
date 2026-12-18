package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"mixgate/internal/auth"
	"mixgate/internal/config"
	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/models"
)

type testEnv struct {
	server    *Server
	cfg       *config.Config
	handler   http.Handler
	store     *database.Store
	superPath string
	superUser string
	superPass string
}

func setupTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	key, err := crypto.LoadOrCreateMasterKey("", filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("load master key: %v", err)
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("new encryptor: %v", err)
	}
	store, err := database.Open(filepath.Join(dir, "test.db"), enc)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	pass := "SuperSecret!123"
	hash, err := crypto.HashPassword(pass)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}

	superAdmin := &models.Admin{
		Username:     "admin",
		PasswordHash: hash,
		Role:         models.RoleSuperAdmin,
		CustomPath:   "/mg-secret",
		Enabled:      true,
	}
	if _, err := store.CreateAdmin(context.Background(), superAdmin); err != nil {
		t.Fatalf("seed super admin: %v", err)
	}

	cfg := &config.Config{
		PanelPort: 2053,
		SubPort:   2096,
		PublicIP:  "203.0.113.10",
	}
	authMgr, err := auth.NewManager("0123456789abcdef0123456789abcdef0123456789abcdef", time.Hour, false)
	if err != nil {
		t.Fatalf("new auth manager: %v", err)
	}
	limiter := auth.NewRateLimiter(5, 15*time.Minute, 15*time.Minute)
	srv := NewServer(cfg, store, authMgr, limiter, nil)

	return &testEnv{
		server:    srv,
		cfg:       cfg,
		handler:   srv.Handler(),
		store:     store,
		superPath: "/mg-secret",
		superUser: "admin",
		superPass: pass,
	}
}

func loginAs(t *testing.T, handler http.Handler, path, username, password string) ([]*http.Cookie, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{
		"username": username,
		"password": password,
	})
	req := httptest.NewRequest(http.MethodPost, path+"/api/auth/login", bytes.NewReader(body))
	req.RemoteAddr = "198.51.100.10:55555"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed with status %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	return rec.Result().Cookies(), resp.CSRFToken
}

func TestUnknownPathsReturn404AndSecurityHeaders(t *testing.T) {
	env := setupTestEnv(t)

	for _, p := range []string{"/", "/unknown", "/api/auth/login", "/admin"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("path %s expected 404, got %d", p, rec.Code)
		}
		if rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Fatalf("missing X-Frame-Options header on %s", p)
		}
		if rec.Header().Get("Content-Security-Policy") == "" {
			t.Fatalf("missing CSP header on %s", p)
		}
	}
}

func TestAdminCRUDAndResellerIsolation(t *testing.T) {
	env := setupTestEnv(t)
	cookies, csrf := loginAs(t, env.handler, env.superPath, env.superUser, env.superPass)

	createBody, _ := json.Marshal(map[string]any{
		"username":            "reseller1",
		"password":            "ResellerPass!123",
		"custom_path":         "/reseller-one",
		"traffic_limit_bytes": 10737418240,
		"max_clients":         25,
		"enabled":             true,
		"permissions": map[string]any{
			"can_create_client": true,
			"can_edit_client":   true,
			"can_view_stats":    true,
		},
	})

	reqNoCSRF := httptest.NewRequest(http.MethodPost, env.superPath+"/api/admins", bytes.NewReader(createBody))
	for _, c := range cookies {
		reqNoCSRF.AddCookie(c)
	}
	recNoCSRF := httptest.NewRecorder()
	env.handler.ServeHTTP(recNoCSRF, reqNoCSRF)
	if recNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF header, got %d", recNoCSRF.Code)
	}

	reqCreate := httptest.NewRequest(http.MethodPost, env.superPath+"/api/admins", bytes.NewReader(createBody))
	for _, c := range cookies {
		reqCreate.AddCookie(c)
	}
	reqCreate.Header.Set(auth.CSRFHeaderName, csrf)
	recCreate := httptest.NewRecorder()
	env.handler.ServeHTTP(recCreate, reqCreate)
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating reseller, got %d: %s", recCreate.Code, recCreate.Body.String())
	}

	var createdResp struct {
		Admin models.Admin `json:"admin"`
	}
	if err := json.Unmarshal(recCreate.Body.Bytes(), &createdResp); err != nil {
		t.Fatalf("decode created admin: %v", err)
	}
	if createdResp.Admin.CustomPath != "/reseller-one" || createdResp.Admin.MaxClients != 25 {
		t.Fatalf("unexpected created admin: %+v", createdResp.Admin)
	}

	resCookies, _ := loginAs(t, env.handler, "/reseller-one", "reseller1", "ResellerPass!123")

	reqResList := httptest.NewRequest(http.MethodGet, "/reseller-one/api/admins", nil)
	for _, c := range resCookies {
		reqResList.AddCookie(c)
	}
	recResList := httptest.NewRecorder()
	env.handler.ServeHTTP(recResList, reqResList)
	if recResList.Code != http.StatusForbidden {
		t.Fatalf("reseller should be forbidden from /api/admins, got %d", recResList.Code)
	}

	reqCrossPath := httptest.NewRequest(http.MethodGet, env.superPath+"/api/auth/me", nil)
	for _, c := range resCookies {
		reqCrossPath.AddCookie(c)
	}
	recCrossPath := httptest.NewRecorder()
	env.handler.ServeHTTP(recCrossPath, reqCrossPath)
	if recCrossPath.Code != http.StatusForbidden {
		t.Fatalf("cross-path session reuse should return 403, got %d", recCrossPath.Code)
	}

	reqDel := httptest.NewRequest(http.MethodDelete, env.superPath+"/api/admins/2", nil)
	for _, c := range cookies {
		reqDel.AddCookie(c)
	}
	reqDel.Header.Set(auth.CSRFHeaderName, csrf)
	recDel := httptest.NewRecorder()
	env.handler.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusOK {
		t.Fatalf("expected 200 deleting reseller, got %d: %s", recDel.Code, recDel.Body.String())
	}
}

func TestSettingsSubDomainFallback(t *testing.T) {
	env := setupTestEnv(t)
	cookies, csrf := loginAs(t, env.handler, env.superPath, env.superUser, env.superPass)

	updateBody, _ := json.Marshal(map[string]any{
		"panel_domain":  "panel.mixgate.example",
		"sub_domain":    "",
		"panel_port":    2053,
		"sub_port":      2096,
		"global_dns":    "1.1.1.1, 9.9.9.9",
		"panel_enabled": true,
		"sub_theme":     "midnight",
	})
	req := httptest.NewRequest(http.MethodPut, env.superPath+"/api/settings", bytes.NewReader(updateBody))
	for _, c := range cookies {
		req.AddCookie(c)
	}
	req.Header.Set(auth.CSRFHeaderName, csrf)
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("update settings failed: %d %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Settings models.PanelSettings `json:"settings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	if resp.Settings.EffectiveSubHost != "panel.mixgate.example" {
		t.Fatalf("expected fallback to panel domain, got %q", resp.Settings.EffectiveSubHost)
	}
	if resp.Settings.EffectiveSubURL != "http://panel.mixgate.example:2096" {
		t.Fatalf("unexpected effective sub url: %q", resp.Settings.EffectiveSubURL)
	}
}
