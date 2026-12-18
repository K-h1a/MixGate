package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mixgate/internal/api"
	"mixgate/internal/auth"
	"mixgate/internal/config"
	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/models"
	"mixgate/internal/pki"
	"mixgate/internal/version"
)

func testCLIConfig(t *testing.T) *config.Config {
	t.Helper()
	dir := t.TempDir()
	return &config.Config{
		DataDir:       dir,
		DBPath:        filepath.Join(dir, "cli.db"),
		MasterKeyPath: filepath.Join(dir, "master.key"),
		PanelHost:     "127.0.0.1",
		PanelPort:     2053,
		SubHost:       "127.0.0.1",
		SubPort:       2096,
		ControlHost:   "127.0.0.1",
		ControlPort:   2083,
		PublicIP:      "198.51.100.5",
	}
}

func TestMasterCLISubcommandsAndDBSync(t *testing.T) {
	cfg := testCLIConfig(t)

	var out bytes.Buffer
	if err := runCLI(cfg, []string{"version"}, &out); err != nil {
		t.Fatalf("version failed: %v", err)
	}
	if !strings.Contains(out.String(), version.Version) {
		t.Fatalf("expected version %q in output %q", version.Version, out.String())
	}

	out.Reset()
	if err := runCLI(cfg, []string{"init-config", "--panel-port", "0", "--sub-port", "0"}, &out); err != nil {
		t.Fatalf("init-config random failed: %v", err)
	}
	if !strings.Contains(out.String(), "PANEL_PORT=") || !strings.Contains(out.String(), "SUB_PORT=") {
		t.Fatalf("unexpected init-config output: %s", out.String())
	}
	if cfg.PanelPort < 10000 || cfg.PanelPort > 60000 || cfg.SubPort < 10000 || cfg.SubPort > 60000 {
		t.Fatalf("expected random ports in 10000-60000, got panel=%d sub=%d", cfg.PanelPort, cfg.SubPort)
	}
	if cfg.PanelPort == cfg.SubPort {
		t.Fatalf("panel_port and sub_port must not collide: %d", cfg.PanelPort)
	}

	if err := runCLI(cfg, []string{"init-config", "--panel-port", "24000", "--sub-port", "24000"}, &out); err == nil {
		t.Fatalf("expected error when panel_port == sub_port")
	}

	out.Reset()
	if err := runCLI(cfg, []string{"set-panel-port", "25001"}, &out); err != nil {
		t.Fatalf("set-panel-port failed: %v", err)
	}
	if err := runCLI(cfg, []string{"set-sub-port", "25002"}, &out); err != nil {
		t.Fatalf("set-sub-port failed: %v", err)
	}
	if err := runCLI(cfg, []string{"set-panel-domain", "panel.mixgate.test"}, &out); err != nil {
		t.Fatalf("set-panel-domain failed: %v", err)
	}
	if err := runCLI(cfg, []string{"set-sub-domain", "sub.mixgate.test"}, &out); err != nil {
		t.Fatalf("set-sub-domain failed: %v", err)
	}

	store, err := openStoreForCLI(cfg)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	ctx := context.Background()
	loaded := &config.Config{PanelPort: 2053, SubPort: 2096}
	applyDBSettingsToConfig(ctx, store, loaded)
	if loaded.PanelPort != 25001 || loaded.SubPort != 25002 {
		t.Fatalf("DB sync mismatch: panel=%d sub=%d", loaded.PanelPort, loaded.SubPort)
	}
	if loaded.PanelDomain != "panel.mixgate.test" || loaded.SubDomain != "sub.mixgate.test" {
		t.Fatalf("domain DB sync mismatch: panel=%q sub=%q", loaded.PanelDomain, loaded.SubDomain)
	}
	_ = store.Close()

	out.Reset()
	if err := runCLI(cfg, []string{"set-sub-domain", ""}, &out); err != nil {
		t.Fatalf("clear sub-domain failed: %v", err)
	}
	store, _ = openStoreForCLI(cfg)
	if got := store.GetSettingOrDefault(ctx, "sub_domain", "fallback"); got != "" {
		t.Fatalf("expected empty sub_domain after clear, got %q", got)
	}
	_ = store.Close()

	out.Reset()
	if err := runCLI(cfg, []string{"debug-check"}, &out); err != nil {
		t.Fatalf("debug-check failed: %v", err)
	}
	diag := out.String()
	for _, want := range []string{"sqlite_integrity", "panel_port", "sub_port", "nodes", "tunnels"} {
		if !strings.Contains(diag, want) {
			t.Fatalf("debug-check output missing %q:\n%s", want, diag)
		}
	}
}

func TestBootstrapScriptEndpoints(t *testing.T) {
	cfg := testCLIConfig(t)
	key, err := crypto.LoadOrCreateMasterKey("", cfg.MasterKeyPath)
	if err != nil {
		t.Fatalf("master key: %v", err)
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("encryptor: %v", err)
	}
	store, err := database.Open(cfg.DBPath, enc)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	authMgr, _ := auth.NewManager("0123456789abcdef0123456789abcdef", time.Hour, false)
	limiter := auth.NewRateLimiter(5, 15*time.Minute, 15*time.Minute)
	srv := api.NewServer(cfg, store, authMgr, limiter, nil)
	handler := srv.Handler()

	ctx := context.Background()
	nodeToken := "tok-node-bootstrap-123"
	mixelToken := "tok-mixel-bootstrap-456"
	exp := time.Now().UTC().Add(10 * time.Minute)
	_, err = store.CreateEnrollmentToken(ctx, pki.HashToken(nodeToken), models.NodeRoleMix, "de-node-1", exp)
	if err != nil {
		t.Fatalf("create node token: %v", err)
	}
	_, err = store.CreateEnrollmentToken(ctx, pki.HashToken(mixelToken), models.NodeRoleMixel, "ir-relay-1", exp)
	if err != nil {
		t.Fatalf("create mixel token: %v", err)
	}

	reqNode := httptest.NewRequest(http.MethodGet, "/api/bootstrap/node/"+nodeToken, nil)
	recNode := httptest.NewRecorder()
	handler.ServeHTTP(recNode, reqNode)
	if recNode.Code != http.StatusOK {
		t.Fatalf("bootstrap node expected 200, got %d (%s)", recNode.Code, recNode.Body.String())
	}
	bodyNode := recNode.Body.String()
	if !strings.HasPrefix(bodyNode, "#!/usr/bin/env bash") || !strings.Contains(bodyNode, nodeToken) || !strings.Contains(bodyNode, "sha256sum -c -") {
		t.Fatalf("unexpected node bootstrap script content")
	}

	reqMixel := httptest.NewRequest(http.MethodGet, "/api/bootstrap/mixel/"+mixelToken, nil)
	recMixel := httptest.NewRecorder()
	handler.ServeHTTP(recMixel, reqMixel)
	if recMixel.Code != http.StatusOK {
		t.Fatalf("bootstrap mixel expected 200, got %d (%s)", recMixel.Code, recMixel.Body.String())
	}
	if !strings.Contains(recMixel.Body.String(), "mixel") || !strings.Contains(recMixel.Body.String(), mixelToken) {
		t.Fatalf("unexpected mixel bootstrap script content")
	}

	reqMismatch := httptest.NewRequest(http.MethodGet, "/api/bootstrap/mixel/"+nodeToken, nil)
	recMismatch := httptest.NewRecorder()
	handler.ServeHTTP(recMismatch, reqMismatch)
	if recMismatch.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on role mismatch, got %d", recMismatch.Code)
	}

	reqBad := httptest.NewRequest(http.MethodGet, "/api/bootstrap/node/invalid-token", nil)
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on invalid token, got %d", recBad.Code)
	}
}

func TestMasterCLIResetAdminAndShowInfo(t *testing.T) {
	cfg := testCLIConfig(t)

	var out bytes.Buffer
	if err := runCLI(cfg, []string{"init-config", "--panel-port", "26001", "--sub-port", "26002"}, &out); err != nil {
		t.Fatalf("init-config failed: %v", err)
	}

	store, err := openStoreForCLI(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	ctx := context.Background()
	super, err := findSuperAdmin(ctx, store)
	if err != nil {
		t.Fatalf("find super: %v", err)
	}
	if err := store.UpdateAdminTOTP(ctx, super.ID, "enc-totp-secret", true); err != nil {
		t.Fatalf("enable totp: %v", err)
	}
	_ = store.Close()

	out.Reset()
	if err := runCLI(cfg, []string{"reset-admin", "--username", "rootadmin", "--password", "RecoveredPass!2026", "--reset-2fa", "--clear-bans"}, &out); err != nil {
		t.Fatalf("reset-admin failed: %v", err)
	}
	resetOut := out.String()
	if !strings.Contains(resetOut, "rootadmin") || !strings.Contains(resetOut, super.CustomPath) || !strings.Contains(resetOut, "disabled") {
		t.Fatalf("unexpected reset-admin output:\n%s", resetOut)
	}

	store, err = openStoreForCLI(cfg)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	updatedSuper, err := store.GetAdminByUsername(ctx, "rootadmin")
	if err != nil {
		t.Fatalf("get updated super-admin: %v", err)
	}
	ok, err := crypto.VerifyPassword("RecoveredPass!2026", updatedSuper.PasswordHash)
	if err != nil || !ok {
		t.Fatalf("updated password hash did not verify: ok=%v err=%v", ok, err)
	}
	if updatedSuper.TOTPEnabled {
		t.Fatalf("expected 2FA to be disabled after --reset-2fa")
	}
	_ = store.Close()

	out.Reset()
	if err := runCLI(cfg, []string{"show-info"}, &out); err != nil {
		t.Fatalf("show-info failed: %v", err)
	}
	infoOut := out.String()
	for _, want := range []string{"Panel URL", "Secret Path", "Sub URL", "26001", "26002", "rootadmin", super.CustomPath} {
		if !strings.Contains(infoOut, want) {
			t.Fatalf("show-info missing %q:\n%s", want, infoOut)
		}
	}
	if strings.Contains(infoOut, "$argon2id$") {
		t.Fatalf("show-info must never expose password hash")
	}
}

func TestMasterCLIMigrateDBAndEnrollLocalNode(t *testing.T) {
	cfg := testCLIConfig(t)
	cfg.ConfigEnvPath = filepath.Join(cfg.DataDir, "config.env")

	var out bytes.Buffer
	if err := runCLI(cfg, []string{"init-config", "--panel-port", "27001", "--sub-port", "27002"}, &out); err != nil {
		t.Fatalf("init-config failed: %v", err)
	}

	credDir := filepath.Join(cfg.DataDir, "node_mix")
	out.Reset()
	if err := runCLI(cfg, []string{"enroll-local-node", "--name", "Local Server", "--output-dir", credDir, "--public-ip", "203.0.113.10"}, &out); err != nil {
		t.Fatalf("enroll-local-node failed: %v", err)
	}
	enrollOut := out.String()
	if !strings.Contains(enrollOut, "NODE_NAME=Local Server") || !strings.Contains(enrollOut, "PUBLIC_HOST=203.0.113.10") {
		t.Fatalf("unexpected enroll-local-node output: %s", enrollOut)
	}
	for _, f := range []string{"agent.key", "agent.crt", "ca.crt", "agent.json"} {
		if _, err := os.Stat(filepath.Join(credDir, f)); err != nil {
			t.Fatalf("expected %s to exist in %s: %v", f, credDir, err)
		}
	}

	dstPath := filepath.Join(cfg.DataDir, "migrated.db")
	out.Reset()
	if err := runCLI(cfg, []string{
		"migrate-db",
		"--from-type", "sqlite",
		"--from-dsn", cfg.DBPath,
		"--to-type", "sqlite",
		"--to-dsn", dstPath,
		"--config-env", cfg.ConfigEnvPath,
	}, &out); err != nil {
		t.Fatalf("migrate-db failed: %v", err)
	}
	migOut := out.String()
	if !strings.Contains(migOut, "Safety backup created") || !strings.Contains(migOut, "Database migration complete") {
		t.Fatalf("unexpected migrate-db output: %s", migOut)
	}

	envRaw, err := os.ReadFile(cfg.ConfigEnvPath)
	if err != nil {
		t.Fatalf("read config.env: %v", err)
	}
	if !strings.Contains(string(envRaw), "DB_TYPE=sqlite") || !strings.Contains(string(envRaw), "DB_DSN="+dstPath) {
		t.Fatalf("config.env not updated properly: %s", string(envRaw))
	}
}
