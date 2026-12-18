package internal_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/gorilla/websocket"

	"mixgate/internal/agenthub"
	"mixgate/internal/api"
	"mixgate/internal/auth"
	"mixgate/internal/config"
	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/models"
	"mixgate/internal/pki"
	"mixgate/internal/subserver"
	"mixgate/internal/version"
)

type auditEnv struct {
	store      *database.Store
	cfg        *config.Config
	apiServer  *api.Server
	subServer  *subserver.Server
	ca         *pki.CA
	hub        *agenthub.Hub
	handler    http.Handler
	superPath  string
	superPass  string
	resellerID int64
	resPath    string
	resPass    string
}

func setupAuditEnv(t *testing.T) *auditEnv {
	t.Helper()
	dir := t.TempDir()
	key, err := crypto.LoadOrCreateMasterKey("", filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("generate master key: %v", err)
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("new encryptor: %v", err)
	}
	store, err := database.Open(filepath.Join(dir, "audit.db"), enc)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	ctx := context.Background()
	superPass := "SuperAuditPass!987654"
	superHash, err := crypto.HashPassword(superPass)
	if err != nil {
		t.Fatalf("hash super pass: %v", err)
	}
	superPath := "/sec-super-99"
	_, err = store.CreateAdmin(ctx, &models.Admin{
		Username:     "superadmin",
		PasswordHash: superHash,
		Role:         models.RoleSuperAdmin,
		CustomPath:   superPath,
		Permissions: models.AdminPermissions{
			CanCreateClient:    true,
			CanEditClient:      true,
			CanDeleteClient:    true,
			CanManageNodes:     true,
			CanViewStats:       true,
			CanManageInbounds:  true,
			CanManageOutbounds: true,
			CanManageRouting:   true,
			CanManageHosts:     true,
			CanViewDocs:        true,
		},
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("create superadmin: %v", err)
	}

	resPass := "ResellerAuditPass!123"
	resHash, err := crypto.HashPassword(resPass)
	if err != nil {
		t.Fatalf("hash reseller pass: %v", err)
	}
	resPath := "/res-audit-01"
	resID, err := store.CreateAdmin(ctx, &models.Admin{
		Username:     "reseller1",
		PasswordHash: resHash,
		Role:         models.RoleReseller,
		CustomPath:   resPath,
		Permissions: models.AdminPermissions{
			CanCreateClient: true,
			CanEditClient:   true,
			CanDeleteClient: true,
			CanViewStats:    true,
		},
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("create reseller: %v", err)
	}

	cfg := &config.Config{
		DataDir:     dir,
		DBPath:      filepath.Join(dir, "audit.db"),
		PanelHost:   "127.0.0.1",
		PanelPort:   2053,
		SubHost:     "127.0.0.1",
		SubPort:     2096,
		ControlHost: "127.0.0.1",
		ControlPort: 2083,
		PublicIP:    "198.51.100.10",
	}

	authMgr, err := auth.NewManager("0123456789abcdef0123456789abcdef", time.Hour, false)
	if err != nil {
		t.Fatalf("auth manager: %v", err)
	}
	limiter := auth.NewRateLimiter(5, 15*time.Minute, 15*time.Minute)
	webFS := fstest.MapFS{
		"index.html": &fstest.MapFile{Data: []byte("<html><body>MixGate</body></html>")},
	}
	ca, err := pki.EnsureCA(ctx, store, "", "127.0.0.1")
	if err != nil {
		t.Fatalf("ensure CA: %v", err)
	}
	hub := agenthub.NewHub(store, ca)

	apiSrv := api.NewServer(cfg, store, authMgr, limiter, webFS)
	apiSrv.SetControlPlane(ca, hub)
	subSrv := subserver.New(subserver.Options{
		Host:     "127.0.0.1",
		Port:     2096,
		Store:    store,
		Config:   cfg,
		Exporter: apiSrv,
	})

	return &auditEnv{
		store:      store,
		cfg:        cfg,
		apiServer:  apiSrv,
		subServer:  subSrv,
		ca:         ca,
		hub:        hub,
		handler:    apiSrv.Handler(),
		superPath:  superPath,
		superPass:  superPass,
		resellerID: resID,
		resPath:    resPath,
		resPass:    resPass,
	}
}

func loginSession(t *testing.T, handler http.Handler, basePath, username, password string) ([]*http.Cookie, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{
		"username": username,
		"password": password,
	})
	req := httptest.NewRequest(http.MethodPost, basePath+"/api/auth/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.50:12345"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login %s failed: status=%d body=%s", username, rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	csrf := ""
	for _, c := range cookies {
		if c.Name == auth.CSRFCookieName {
			csrf = c.Value
		}
	}
	if csrf == "" {
		t.Fatalf("expected csrf cookie on login for %s", username)
	}
	return cookies, csrf
}

func TestSecurityAudit_SecretPathsAndNoLeakage(t *testing.T) {
	env := setupAuditEnv(t)

	for _, target := range []string{"/", "/admin", "/login", "/api/admins", "/random-unknown-path"} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for %s, got %d", target, rec.Code)
		}
		body := rec.Body.String()
		if strings.Contains(body, env.superPath) || strings.Contains(body, env.resPath) || strings.Contains(body, "goroutine") {
			t.Fatalf("path %s leaked sensitive info: %s", target, body)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/api/version", nil)
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/version, got %d", rec.Code)
	}
	var verResp map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &verResp); err != nil {
		t.Fatalf("decode /api/version: %v", err)
	}
	if verResp["version"] != version.Version {
		t.Fatalf("expected version %q, got %q", version.Version, verResp["version"])
	}
}

func TestSecurityAudit_SubServerIsolation(t *testing.T) {
	env := setupAuditEnv(t)
	subHandler := env.subServer.Handler()

	for _, target := range []string{"/", "/sub/nonexistent-token-xyz", "/api/admins", "/api/settings", env.superPath + "/api/admins"} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		rec := httptest.NewRecorder()
		subHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("sub server expected 404 for %s, got %d", target, rec.Code)
		}
	}
}

func TestSecurityAudit_BruteForceLockout(t *testing.T) {
	env := setupAuditEnv(t)
	badBody, _ := json.Marshal(map[string]string{
		"username": "superadmin",
		"password": "wrong-password",
	})

	for attempt := 1; attempt <= 5; attempt++ {
		req := httptest.NewRequest(http.MethodPost, env.superPath+"/api/auth/login", bytes.NewReader(badBody))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "198.51.100.77:5555"
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		if attempt < 5 && rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", attempt, rec.Code)
		}
		if attempt == 5 && rec.Code != http.StatusUnauthorized && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("attempt 5 expected 401 or 429, got %d", rec.Code)
		}
	}

	req6 := httptest.NewRequest(http.MethodPost, env.superPath+"/api/auth/login", bytes.NewReader(badBody))
	req6.Header.Set("Content-Type", "application/json")
	req6.RemoteAddr = "198.51.100.77:5555"
	rec6 := httptest.NewRecorder()
	env.handler.ServeHTTP(rec6, req6)
	if rec6.Code != http.StatusTooManyRequests {
		t.Fatalf("6th attempt expected 429 Too Many Requests, got %d", rec6.Code)
	}
}

func TestSecurityAudit_CSRFProtection(t *testing.T) {
	env := setupAuditEnv(t)
	cookies, csrf := loginSession(t, env.handler, env.superPath, "superadmin", env.superPass)

	payload := []byte(`{"panel_domain":"panel.example.com","sub_domain":"","panel_port":2053,"sub_port":2096,"global_dns":"1.1.1.1","panel_enabled":true,"sub_theme":"carbon-dark"}`)

	reqNoCSRF := httptest.NewRequest(http.MethodPut, env.superPath+"/api/settings", bytes.NewReader(payload))
	reqNoCSRF.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		reqNoCSRF.AddCookie(c)
	}
	recNoCSRF := httptest.NewRecorder()
	env.handler.ServeHTTP(recNoCSRF, reqNoCSRF)
	if recNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF header, got %d", recNoCSRF.Code)
	}

	reqWrongCSRF := httptest.NewRequest(http.MethodPut, env.superPath+"/api/settings", bytes.NewReader(payload))
	reqWrongCSRF.Header.Set("Content-Type", "application/json")
	reqWrongCSRF.Header.Set(auth.CSRFHeaderName, "mismatch-token")
	for _, c := range cookies {
		reqWrongCSRF.AddCookie(c)
	}
	recWrongCSRF := httptest.NewRecorder()
	env.handler.ServeHTTP(recWrongCSRF, reqWrongCSRF)
	if recWrongCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 with wrong CSRF header, got %d", recWrongCSRF.Code)
	}

	reqValid := httptest.NewRequest(http.MethodPut, env.superPath+"/api/settings", bytes.NewReader(payload))
	reqValid.Header.Set("Content-Type", "application/json")
	reqValid.Header.Set(auth.CSRFHeaderName, csrf)
	for _, c := range cookies {
		reqValid.AddCookie(c)
	}
	recValid := httptest.NewRecorder()
	env.handler.ServeHTTP(recValid, reqValid)
	if recValid.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid CSRF header, got %d (%s)", recValid.Code, recValid.Body.String())
	}
}

func TestSecurityAudit_SecurityHeaders(t *testing.T) {
	env := setupAuditEnv(t)
	req := httptest.NewRequest(http.MethodGet, env.superPath+"/", nil)
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)

	required := map[string]string{
		"Content-Security-Policy": "default-src 'self'",
		"X-Frame-Options":         "DENY",
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "no-referrer",
	}
	for hdr, wantSubstr := range required {
		got := rec.Header().Get(hdr)
		if !strings.Contains(got, wantSubstr) {
			t.Fatalf("header %s = %q, expected substring %q", hdr, got, wantSubstr)
		}
	}
}

func TestSecurityAudit_ResellerRBACAndCrossAdminIsolation(t *testing.T) {
	env := setupAuditEnv(t)
	ctx := context.Background()

	nodeID, err := env.store.CreateNode(ctx, &models.Node{
		NodeUUID:        "uuid-rbac-node-1",
		Name:            "rbac-node",
		Host:            "198.51.100.20",
		NodeRole:        models.NodeRoleMix,
		CertFingerprint: "fp-rbac-1",
		Status:          "online",
		ErrorLogs:       []string{},
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inbID, err := env.store.CreateInbound(ctx, &models.Inbound{
		NodeID:       nodeID,
		Tag:          "wg-rbac",
		Protocol:     "wireguard",
		Engine:       "kernel_wg",
		ListenPort:   51820,
		SettingsJSON: `{"interface_name":"wg0","subnet":"10.66.0.0/24","mtu":1420}`,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}

	superAdmin, err := env.store.GetAdminByCustomPath(ctx, env.superPath)
	if err != nil {
		t.Fatalf("load superadmin: %v", err)
	}
	superClientID, err := env.store.CreateClient(ctx, &models.Client{
		InboundID:   inbID,
		AdminID:     superAdmin.ID,
		EmailOrName: "super-private-client",
		SubToken:    "tok-super-private",
		MaxDevices:  1,
		ConfigJSON:  `{"public_key":"pk1","private_key":"sk1","address":"10.66.0.2/32"}`,
		Enabled:     true,
	})
	if err != nil {
		t.Fatalf("create super client: %v", err)
	}

	resCookies, resCSRF := loginSession(t, env.handler, env.resPath, "reseller1", env.resPass)

	blockedCalls := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, env.resPath + "/api/admins", ""},
		{http.MethodPost, env.resPath + "/api/admins", `{"username":"hacker"}`},
		{http.MethodPut, env.resPath + "/api/settings", `{"panel_port":2053,"sub_port":2096}`},
		{http.MethodGet, env.resPath + "/api/federation-keys", ""},
		{http.MethodPost, env.resPath + "/api/federation-keys", `{"name":"stolen"}`},
		{http.MethodDelete, fmt.Sprintf("%s/api/clients/%d", env.resPath, superClientID), ""},
		{http.MethodGet, fmt.Sprintf("%s/api/clients/%d/export", env.resPath, superClientID), ""},
	}

	for _, tc := range blockedCalls {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set(auth.CSRFHeaderName, resCSRF)
		for _, c := range resCookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			t.Fatalf("reseller %s %s expected 403/404, got %d (%s)", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestSecurityAudit_MTLSAndZeroShellGuarantee(t *testing.T) {
	env := setupAuditEnv(t)
	ctx := context.Background()

	ts := httptest.NewUnstartedServer(env.hub.Handler())
	ts.TLS = env.ca.ServerTLSConfig()
	ts.StartTLS()
	defer ts.Close()

	wsURL := "wss" + strings.TrimPrefix(ts.URL, "https") + "/agent/ws"

	rogueCA, err := pki.GenerateCA(pki.DefaultRSAKeyBits)
	if err != nil {
		t.Fatalf("generate rogue CA: %v", err)
	}
	rogueKey, rogueCSR, err := pki.GenerateClientKeyAndCSR("rogue-agent", pki.DefaultRSAKeyBits)
	if err != nil {
		t.Fatalf("generate rogue CSR: %v", err)
	}
	rogueCert, _, err := rogueCA.SignAgentCSRWithRole(rogueCSR, "rogue-uuid", models.NodeRoleMix, time.Hour)
	if err != nil {
		t.Fatalf("sign rogue cert: %v", err)
	}
	rogueTLS, err := pki.ClientTLSConfig(env.ca.CertPEM, rogueCert, rogueKey, "mixgate-master")
	if err != nil {
		t.Fatalf("rogue tls config: %v", err)
	}
	rogueDialer := websocket.Dialer{TLSClientConfig: rogueTLS, HandshakeTimeout: 3 * time.Second}
	if conn, _, err := rogueDialer.Dial(wsURL, nil); err == nil {
		_ = conn.Close()
		t.Fatalf("expected wrong-CA client certificate to be rejected by mTLS")
	}

	unsignedDialer := websocket.Dialer{
		TLSClientConfig:  &tls.Config{InsecureSkipVerify: true},
		HandshakeTimeout: 3 * time.Second,
	}
	if conn, _, err := unsignedDialer.Dial(wsURL, nil); err == nil {
		_ = conn.Close()
		t.Fatalf("expected connection without client certificate to be rejected by mTLS")
	}

	validKey, validCSR, err := pki.GenerateClientKeyAndCSR("valid-agent", pki.DefaultRSAKeyBits)
	if err != nil {
		t.Fatalf("generate valid CSR: %v", err)
	}
	nodeUUID := "valid-audit-uuid"
	validCert, fp, err := env.ca.SignAgentCSRWithRole(validCSR, nodeUUID, models.NodeRoleMix, time.Hour)
	if err != nil {
		t.Fatalf("sign valid cert: %v", err)
	}
	nodeID, err := env.store.CreateNode(ctx, &models.Node{
		NodeUUID:        nodeUUID,
		Name:            "audit-mtls-node",
		Host:            "127.0.0.1",
		NodeRole:        models.NodeRoleMix,
		CertFingerprint: fp,
		Status:          "offline",
		ErrorLogs:       []string{},
	})
	if err != nil {
		t.Fatalf("create valid node: %v", err)
	}

	validTLS, err := pki.ClientTLSConfig(env.ca.CertPEM, validCert, validKey, "mixgate-master")
	if err != nil {
		t.Fatalf("valid tls config: %v", err)
	}
	validDialer := websocket.Dialer{TLSClientConfig: validTLS, HandshakeTimeout: 3 * time.Second}
	conn, resp, err := validDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("valid mTLS connection failed: %v", err)
	}
	defer conn.Close()
	if resp.Header.Get("X-MixGate-Master-Version") != version.Version {
		t.Fatalf("expected X-MixGate-Master-Version=%q, got %q", version.Version, resp.Header.Get("X-MixGate-Master-Version"))
	}

	for _, forbidden := range []string{"EXEC_SHELL", "RUN_COMMAND", "BASH_EVAL", "SHELL_PROXY"} {
		if agenthub.IsAllowedMessageType(forbidden) {
			t.Fatalf("disallowed RPC type %q must not be allowed", forbidden)
		}
	}

	shellEnv := agenthub.Envelope{
		Type:    "EXEC_SHELL",
		Payload: json.RawMessage(`{"cmd":"id"}`),
	}
	if err := conn.WriteJSON(shellEnv); err != nil {
		t.Fatalf("write disallowed envelope: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		var tmp agenthub.Envelope
		if rErr := conn.ReadJSON(&tmp); rErr != nil {
			break
		}
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		n, gErr := env.store.GetNodeByID(ctx, nodeID)
		if gErr == nil && strings.Contains(n.LastError, "rejected disallowed rpc message type") {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	n, _ := env.store.GetNodeByID(ctx, nodeID)
	t.Fatalf("expected master hub to record rejected disallowed rpc message error, got last_error=%q", n.LastError)
}

func TestSecurityAudit_DatabaseEncryptionAtRest(t *testing.T) {
	env := setupAuditEnv(t)
	ctx := context.Background()

	secretTGToken := "123456789:AABBCCDDEEFFGGHHIIJJKKLLMMNNOOPP"
	if err := env.store.SetSetting(ctx, "telegram_bot_token", secretTGToken, true); err != nil {
		t.Fatalf("set encrypted telegram token: %v", err)
	}

	secret3xuiToken := "super-secret-3xui-bearer-token-999"
	encCreds, err := env.store.EncryptPanelCredentials(models.NodePanelCredentials{
		Token:    secret3xuiToken,
		Password: "3xui-plain-password-xyz",
	})
	if err != nil {
		t.Fatalf("encrypt panel creds: %v", err)
	}
	_, err = env.store.CreateNodePanel(ctx, &models.NodePanel{
		Name:            "remote-3xui",
		PanelType:       models.PanelType3xUI,
		BaseURL:         "https://3xui.example.com:2053/panel",
		AuthMode:        models.PanelAuthBearer,
		CredentialsEnc:  encCreds,
		TLSMode:         "verify",
		PermissionLevel: models.PermFullControl,
		APIGeneration:   "auto",
		Status:          models.PanelStatusOnline,
		Enabled:         true,
	})
	if err != nil {
		t.Fatalf("create node panel: %v", err)
	}

	nodeID, err := env.store.CreateNode(ctx, &models.Node{
		NodeUUID:        "uuid-enc-node",
		Name:            "enc-node",
		Host:            "198.51.100.30",
		NodeRole:        models.NodeRoleMix,
		CertFingerprint: "fp-enc",
		Status:          "online",
		ErrorLogs:       []string{},
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	wgPrivKey := "WG-PRIVATE-KEY-PLAINTEXT-SENTINEL-VALUE"
	inbID, err := env.store.CreateInbound(ctx, &models.Inbound{
		NodeID:       nodeID,
		Tag:          "wg-enc",
		Protocol:     "wireguard",
		Engine:       "kernel_wg",
		ListenPort:   51821,
		SettingsJSON: fmt.Sprintf(`{"private_key":%q,"public_key":"pub","subnet":"10.77.0.0/24"}`, wgPrivKey),
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	clientPrivKey := "CLIENT-PRIVATE-KEY-SENTINEL-VALUE"
	_, err = env.store.CreateClient(ctx, &models.Client{
		InboundID:   inbID,
		AdminID:     1,
		EmailOrName: "enc-client",
		SubToken:    "tok-enc-client",
		MaxDevices:  1,
		ConfigJSON:  fmt.Sprintf(`{"private_key":%q,"public_key":"cpub"}`, clientPrivKey),
		Enabled:     true,
	})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	var rawPassHash string
	if err := env.store.DB().QueryRowContext(ctx, "SELECT password_hash FROM admins WHERE username = 'superadmin'").Scan(&rawPassHash); err != nil {
		t.Fatalf("query admin password_hash: %v", err)
	}
	if strings.Contains(rawPassHash, env.superPass) || !strings.HasPrefix(rawPassHash, "$argon2id$") {
		t.Fatalf("admin password must be Argon2id hashed, got %q", rawPassHash)
	}

	var rawTGVal string
	if err := env.store.DB().QueryRowContext(ctx, "SELECT value_enc FROM settings WHERE key = 'telegram_bot_token'").Scan(&rawTGVal); err != nil {
		t.Fatalf("query raw telegram setting: %v", err)
	}
	if strings.Contains(rawTGVal, secretTGToken) {
		t.Fatalf("telegram token stored in plaintext in SQLite!")
	}

	var rawCAKey string
	if err := env.store.DB().QueryRowContext(ctx, "SELECT value_enc FROM settings WHERE key = ?", pki.SettingCAKeyPEM).Scan(&rawCAKey); err != nil {
		t.Fatalf("query raw CA key setting: %v", err)
	}
	if strings.Contains(rawCAKey, "PRIVATE KEY") {
		t.Fatalf("master CA private key stored in plaintext in SQLite!")
	}

	var rawPanelCreds string
	if err := env.store.DB().QueryRowContext(ctx, "SELECT credentials_enc FROM node_panels WHERE name = 'remote-3xui'").Scan(&rawPanelCreds); err != nil {
		t.Fatalf("query raw node panel creds: %v", err)
	}
	if strings.Contains(rawPanelCreds, secret3xuiToken) || strings.Contains(rawPanelCreds, "3xui-plain-password-xyz") {
		t.Fatalf("3x-ui credentials stored in plaintext in SQLite!")
	}

	var rawInbSettings string
	if err := env.store.DB().QueryRowContext(ctx, "SELECT settings_enc FROM inbounds WHERE tag = 'wg-enc'").Scan(&rawInbSettings); err != nil {
		t.Fatalf("query raw inbound settings: %v", err)
	}
	if strings.Contains(rawInbSettings, wgPrivKey) {
		t.Fatalf("inbound WireGuard private key stored in plaintext in SQLite!")
	}

	var rawClientCfg string
	if err := env.store.DB().QueryRowContext(ctx, "SELECT config_enc FROM clients WHERE email_or_name = 'enc-client'").Scan(&rawClientCfg); err != nil {
		t.Fatalf("query raw client config: %v", err)
	}
	if strings.Contains(rawClientCfg, clientPrivKey) {
		t.Fatalf("client WireGuard private key stored in plaintext in SQLite!")
	}

	_ = io.Discard
}
