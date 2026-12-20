package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mixgate/internal/agenthub"
	"mixgate/internal/auth"
	"mixgate/internal/config"
	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/models"
	"mixgate/internal/pki"
)

func setupPhase2Server(t *testing.T) (*Server, *database.Store, http.Handler, string, string) {
	t.Helper()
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
	t.Cleanup(func() { _ = store.Close() })

	cfg := &config.Config{
		PanelPort:   2053,
		SubPort:     2096,
		ControlPort: 2083,
		PublicIP:    "127.0.0.1",
	}
	authMgr, err := auth.NewManager("super-secret-jwt-key-32-chars-minimum", time.Hour, false)
	if err != nil {
		t.Fatalf("auth manager: %v", err)
	}
	limiter := auth.NewRateLimiter(20, time.Minute, time.Minute)
	ca, err := pki.EnsureCAWithBits(context.Background(), store, 2048, "127.0.0.1")
	if err != nil {
		t.Fatalf("EnsureCA: %v", err)
	}
	hub := agenthub.NewHub(store, ca)
	srv := NewServer(cfg, store, authMgr, limiter, nil)
	srv.SetControlPlane(ca, hub)

	superHash, _ := crypto.HashPassword("SuperPass123!")
	_, err = store.CreateAdmin(context.Background(), &models.Admin{
		Username:     "super",
		PasswordHash: superHash,
		Role:         models.RoleSuperAdmin,
		CustomPath:   "/superpath",
		Permissions: models.AdminPermissions{
			CanCreateClient:    true,
			CanEditClient:      true,
			CanDeleteClient:    true,
			CanManageNodes:     true,
			CanViewStats:       true,
			CanManageInbounds:  true,
			CanManageOutbounds: true,
			CanManageRouting:   true,
			CanViewDocs:        true,
		},
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("create super: %v", err)
	}

	resHash, _ := crypto.HashPassword("ResellerPass123!")
	_, err = store.CreateAdmin(context.Background(), &models.Admin{
		Username:     "reseller",
		PasswordHash: resHash,
		Role:         models.RoleReseller,
		CustomPath:   "/respath",
		MaxClients:   1,
		Permissions: models.AdminPermissions{
			CanCreateClient: true,
			CanEditClient:   true,
			CanDeleteClient: false,
			CanManageNodes:  false,
			CanViewStats:    true,
		},
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("create reseller: %v", err)
	}

	return srv, store, srv.Handler(), "/superpath", "/respath"
}

func loginSession(t *testing.T, handler http.Handler, basePath, username, password string) ([]*http.Cookie, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": username, "password": password})
	req := httptest.NewRequest(http.MethodPost, basePath+"/api/auth/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login %s failed (%d): %s", username, rec.Code, rec.Body.String())
	}
	var resp struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	return rec.Result().Cookies(), resp.CSRFToken
}

func doAuthedJSON(handler http.Handler, method, path string, cookies []*http.Cookie, csrf string, payload any) *httptest.ResponseRecorder {
	var bodyBytes []byte
	if payload != nil {
		bodyBytes, _ = json.Marshal(payload)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestPhase2EnrollmentInboundsClientsAndRBAC(t *testing.T) {
	_, store, handler, superPath, resPath := setupPhase2Server(t)

	superCookies, superCSRF := loginSession(t, handler, superPath, "super", "SuperPass123!")
	resCookies, resCSRF := loginSession(t, handler, resPath, "reseller", "ResellerPass123!")

	rec := doAuthedJSON(handler, http.MethodPost, resPath+"/api/nodes/enroll-token", resCookies, resCSRF, map[string]any{
		"node_name": "forbidden-node",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected reseller without can_manage_nodes to get 403, got %d", rec.Code)
	}

	rec = doAuthedJSON(handler, http.MethodPost, superPath+"/api/nodes/enroll-token", superCookies, superCSRF, map[string]any{
		"node_name":   "de-node-1",
		"target_type": "node_mix",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create enroll token failed (%d): %s", rec.Code, rec.Body.String())
	}
	var tokResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &tokResp)

	_, csrPEM, err := pki.GenerateClientKeyAndCSR("de-node-1", 2048)
	if err != nil {
		t.Fatalf("csr: %v", err)
	}
	enrollBody, _ := json.Marshal(map[string]any{
		"token":         tokResp.Token,
		"csr_pem":       string(csrPEM),
		"host":          "203.0.113.10",
		"agent_version": "0.2.0",
	})
	enrollReq := httptest.NewRequest(http.MethodPost, "/api/enroll", bytes.NewReader(enrollBody))
	enrollRec := httptest.NewRecorder()
	handler.ServeHTTP(enrollRec, enrollReq)
	if enrollRec.Code != http.StatusCreated {
		t.Fatalf("enroll failed (%d): %s", enrollRec.Code, enrollRec.Body.String())
	}
	var enrollResp struct {
		NodeID int64 `json:"node_id"`
	}
	_ = json.Unmarshal(enrollRec.Body.Bytes(), &enrollResp)

	reuseReq := httptest.NewRequest(http.MethodPost, "/api/enroll", bytes.NewReader(enrollBody))
	reuseRec := httptest.NewRecorder()
	handler.ServeHTTP(reuseRec, reuseReq)
	if reuseRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected single-use token reuse to return 401, got %d", reuseRec.Code)
	}

	expiredHash := pki.HashToken("expired-tok-123")
	_, _ = store.CreateEnrollmentToken(context.Background(), expiredHash, "node_mix", "exp-node", time.Now().UTC().Add(-time.Minute))
	expBody, _ := json.Marshal(map[string]any{"token": "expired-tok-123", "csr_pem": string(csrPEM)})
	expRec := httptest.NewRecorder()
	handler.ServeHTTP(expRec, httptest.NewRequest(http.MethodPost, "/api/enroll", bytes.NewReader(expBody)))
	if expRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected expired token to return 401, got %d", expRec.Code)
	}

	kgRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds/keygen", superCookies, superCSRF, map[string]any{
		"type": "wireguard",
	})
	if kgRec.Code != http.StatusOK {
		t.Fatalf("keygen failed (%d): %s", kgRec.Code, kgRec.Body.String())
	}
	var wgKeys map[string]string
	_ = json.Unmarshal(kgRec.Body.Bytes(), &wgKeys)

	inbRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", superCookies, superCSRF, map[string]any{
		"node_id":     enrollResp.NodeID,
		"tag":         "wg-main",
		"protocol":    "wireguard",
		"listen_port": 51820,
		"settings": map[string]any{
			"interface_name": "wg0",
			"address_cidr":   "10.66.66.1/24",
			"private_key":    wgKeys["private_key"],
			"public_key":     wgKeys["public_key"],
			"mtu":            1420,
		},
		"enabled": true,
	})
	if inbRec.Code != http.StatusCreated {
		t.Fatalf("create inbound failed (%d): %s", inbRec.Code, inbRec.Body.String())
	}
	var inbResp struct {
		Inbound models.Inbound `json:"inbound"`
	}
	_ = json.Unmarshal(inbRec.Body.Bytes(), &inbResp)

	conflictRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", superCookies, superCSRF, map[string]any{
		"node_id":     enrollResp.NodeID,
		"tag":         "wg-dup-port",
		"protocol":    "wireguard",
		"listen_port": 51820,
	})
	if conflictRec.Code != http.StatusConflict {
		t.Fatalf("expected port conflict 409, got %d", conflictRec.Code)
	}

	cl1Rec := doAuthedJSON(handler, http.MethodPost, resPath+"/api/clients", resCookies, resCSRF, map[string]any{
		"inbound_id":  inbResp.Inbound.ID,
		"email_or_name": "res-user-1",
		"max_devices": 2,
		"enabled":     true,
	})
	if cl1Rec.Code != http.StatusCreated {
		t.Fatalf("reseller create client 1 failed (%d): %s", cl1Rec.Code, cl1Rec.Body.String())
	}
	var cl1Resp struct {
		Client models.Client `json:"client"`
	}
	_ = json.Unmarshal(cl1Rec.Body.Bytes(), &cl1Resp)

	cl2Rec := doAuthedJSON(handler, http.MethodPost, resPath+"/api/clients", resCookies, resCSRF, map[string]any{
		"inbound_id":    inbResp.Inbound.ID,
		"email_or_name": "res-user-2",
		"max_devices":   1,
		"enabled":       true,
	})
	if cl2Rec.Code != http.StatusForbidden {
		t.Fatalf("expected reseller max_clients=1 quota to reject 2nd client with 403, got %d", cl2Rec.Code)
	}

	expClientRec := doAuthedJSON(handler, http.MethodGet, fmt.Sprintf("%s/api/clients/%d/export", resPath, cl1Resp.Client.ID), resCookies, resCSRF, nil)
	if expClientRec.Code != http.StatusOK {
		t.Fatalf("export client failed (%d): %s", expClientRec.Code, expClientRec.Body.String())
	}
	var expClientResp struct {
		Configs []exportedConfigItem `json:"configs"`
	}
	_ = json.Unmarshal(expClientRec.Body.Bytes(), &expClientResp)
	if len(expClientResp.Configs) != 1 || !strings.Contains(expClientResp.Configs[0].Content, "[Interface]") {
		t.Fatalf("expected 1 wireguard .conf device config (device_limit must not duplicate configs), got %d", len(expClientResp.Configs))
	}

	if delRec := doAuthedJSON(handler, http.MethodDelete, fmt.Sprintf("%s/api/clients/%d", resPath, cl1Resp.Client.ID), resCookies, resCSRF, nil); delRec.Code != http.StatusForbidden {
		t.Fatalf("expected reseller without can_delete_client to get 403, got %d", delRec.Code)
	}
}

func TestPhase25ShareLinkExports(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	superCookies, superCSRF := loginSession(t, handler, superPath, "super", "SuperPass123!")

	nodeID, err := store.CreateNode(context.Background(), &models.Node{
		NodeUUID: "export-test-node", Name: "exp-node", Host: "203.0.113.50", Status: "online",
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	cases := []struct {
		tag        string
		protocol   string
		port       int
		settings   map[string]any
		wantPrefix string
		wantSubstr string
	}{
		{
			tag: "vless-xhttp", protocol: "vless", port: 443,
			settings: map[string]any{
				"flow": "xtls-rprx-vision",
				"stream": map[string]any{
					"network":  "xhttp",
					"security": "reality",
					"xhttp":    map[string]any{"path": "/x", "mode": "auto"},
					"reality":  map[string]any{"dest": "www.microsoft.com:443", "server_names": []string{"www.microsoft.com"}, "public_key": "pub123", "short_ids": []string{"aabbccdd"}, "fingerprint": "chrome"},
				},
			},
			wantPrefix: "vless://", wantSubstr: "type=xhttp",
		},
		{
			tag: "ss-2022", protocol: "shadowsocks", port: 8388,
			settings:   map[string]any{"ss_method": "2022-blake3-aes-128-gcm", "ss_password": "c2VydmVya2V5MTIzNDU2Nw=="},
			wantPrefix: "ss://", wantSubstr: "@203.0.113.50:8388",
		},
		{
			tag: "hy2-salamander", protocol: "hysteria2", port: 9443,
			settings:   map[string]any{"hysteria_obfs": "salamander", "hysteria_obfs_password": "obfspass", "stream": map[string]any{"security": "tls", "tls": map[string]any{"server_name": "hy2.example.com"}}},
			wantPrefix: "hysteria2://", wantSubstr: "obfs=salamander",
		},
		{
			tag: "mt-sponsor", protocol: "mtproto", port: 8443,
			settings:   map[string]any{"bare_secret": "0123456789abcdef0123456789abcdef", "fake_tls_domain": "www.google.com", "ad_tag": "abcdef0123456789abcdef0123456789"},
			wantPrefix: "tg://proxy?", wantSubstr: "secret=ee0123456789abcdef0123456789abcdef",
		},
		{
			tag: "ovpn-udp", protocol: "openvpn", port: 1194,
			settings:   map[string]any{"transport": "udp", "cipher": "AES-256-GCM", "auth_digest": "SHA256"},
			wantPrefix: "client\n", wantSubstr: "remote 203.0.113.50 1194",
		},
	}

	for _, tc := range cases {
		inbRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", superCookies, superCSRF, map[string]any{
			"node_id": nodeID, "tag": tc.tag, "protocol": tc.protocol, "listen_port": tc.port, "settings": tc.settings, "enabled": true,
		})
		if inbRec.Code != http.StatusCreated {
			t.Fatalf("%s create inbound failed (%d): %s", tc.tag, inbRec.Code, inbRec.Body.String())
		}
		var inbResp struct {
			Inbound models.Inbound `json:"inbound"`
		}
		_ = json.Unmarshal(inbRec.Body.Bytes(), &inbResp)

		clRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/clients", superCookies, superCSRF, map[string]any{
			"inbound_id": inbResp.Inbound.ID, "email_or_name": "user-" + tc.tag, "enabled": true,
		})
		if clRec.Code != http.StatusCreated {
			t.Fatalf("%s create client failed (%d): %s", tc.tag, clRec.Code, clRec.Body.String())
		}
		var clResp struct {
			Client models.Client `json:"client"`
		}
		_ = json.Unmarshal(clRec.Body.Bytes(), &clResp)

		expRec := doAuthedJSON(handler, http.MethodGet, fmt.Sprintf("%s/api/clients/%d/export", superPath, clResp.Client.ID), superCookies, superCSRF, nil)
		if expRec.Code != http.StatusOK {
			t.Fatalf("%s export failed (%d): %s", tc.tag, expRec.Code, expRec.Body.String())
		}
		var expResp struct {
			PrimaryURI string `json:"primary_uri"`
		}
		_ = json.Unmarshal(expRec.Body.Bytes(), &expResp)
		if !strings.HasPrefix(expResp.PrimaryURI, tc.wantPrefix) || !strings.Contains(expResp.PrimaryURI, tc.wantSubstr) {
			t.Fatalf("%s unexpected export: %q", tc.tag, expResp.PrimaryURI)
		}
		if tc.protocol == "vless" && strings.Contains(expResp.PrimaryURI, "flow=") {
			t.Fatalf("expected flow to be cleared on xhttp vless export: %q", expResp.PrimaryURI)
		}
	}
}

func TestPhase26XrayAndAmneziaValidation(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	superCookies, superCSRF := loginSession(t, handler, superPath, "super", "SuperPass123!")

	nodeID, err := store.CreateNode(context.Background(), &models.Node{
		NodeUUID: "p26-node", Name: "p26-node", Host: "203.0.113.60", Status: "online",
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	rejectCases := []struct {
		name     string
		protocol string
		port     int
		settings map[string]any
	}{
		{
			name: "vmess-reality-rejected", protocol: "vmess", port: 21001,
			settings: map[string]any{"stream": map[string]any{"network": "raw", "security": "reality"}},
		},
		{
			name: "vless-ws-reality-rejected", protocol: "vless", port: 21002,
			settings: map[string]any{"stream": map[string]any{"network": "ws", "security": "reality"}},
		},
		{
			name: "vless-kcp-tls-rejected", protocol: "vless", port: 21003,
			settings: map[string]any{"stream": map[string]any{"network": "kcp", "security": "tls"}},
		},
		{
			name: "awg-s1-plus-56-eq-s2-rejected", protocol: "amneziawg", port: 21004,
			settings: map[string]any{
				"interface_name": "awg0",
				"amnezia":        map[string]any{"jc": 5, "jmin": 8, "jmax": 80, "s1": 20, "s2": 76, "h1": 100, "h2": 200, "h3": 300, "h4": 400},
			},
		},
		{
			name: "awg-duplicate-headers-rejected", protocol: "amneziawg", port: 21005,
			settings: map[string]any{
				"interface_name": "awg1",
				"amnezia":        map[string]any{"jc": 5, "jmin": 8, "jmax": 80, "s1": 30, "s2": 60, "h1": 100, "h2": 100, "h3": 300, "h4": 400},
			},
		},
		{
			name: "awg-jmin-ge-jmax-rejected", protocol: "amneziawg", port: 21006,
			settings: map[string]any{
				"interface_name": "awg2",
				"amnezia":        map[string]any{"jc": 5, "jmin": 80, "jmax": 80, "s1": 30, "s2": 60, "h1": 100, "h2": 200, "h3": 300, "h4": 400},
			},
		},
	}

	for _, tc := range rejectCases {
		rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", superCookies, superCSRF, map[string]any{
			"node_id": nodeID, "tag": tc.name, "protocol": tc.protocol, "listen_port": tc.port, "settings": tc.settings, "enabled": true,
		})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: expected 400 BadRequest, got %d: %s", tc.name, rec.Code, rec.Body.String())
		}
	}

	okReality := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", superCookies, superCSRF, map[string]any{
		"node_id": nodeID, "tag": "vless-rel-norm", "protocol": "vless", "listen_port": 21010,
		"settings": map[string]any{
			"flow": "xtls-rprx-vision",
			"stream": map[string]any{
				"network":  "raw",
				"security": "reality",
				"raw":      map[string]any{"header_type": "http", "http_path": "/bad"},
				"reality":  map[string]any{"dest": "www.apple.com:443"},
			},
		},
	})
	if okReality.Code != http.StatusCreated {
		t.Fatalf("expected valid reality inbound created, got %d: %s", okReality.Code, okReality.Body.String())
	}
	var relResp struct {
		Inbound models.Inbound `json:"inbound"`
	}
	_ = json.Unmarshal(okReality.Body.Bytes(), &relResp)
	if !strings.Contains(relResp.Inbound.SettingsJSON, `"header_type":"none"`) {
		t.Fatalf("expected raw header_type normalized to none, got %s", relResp.Inbound.SettingsJSON)
	}

	okAWG := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", superCookies, superCSRF, map[string]any{
		"node_id": nodeID, "tag": "awg-valid", "protocol": "amneziawg", "listen_port": 21011,
		"settings": map[string]any{
			"interface_name": "awg0",
			"address_cidr":   "10.66.66.1/24",
			"amnezia":        map[string]any{"jc": 5, "jmin": 8, "jmax": 80, "s1": 30, "s2": 60, "h1": 1001, "h2": 2002, "h3": 3003, "h4": 4004},
		},
	})
	if okAWG.Code != http.StatusCreated {
		t.Fatalf("expected valid amneziawg inbound created, got %d: %s", okAWG.Code, okAWG.Body.String())
	}
}
