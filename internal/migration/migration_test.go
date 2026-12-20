package migration

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/models"

	_ "modernc.org/sqlite"
)

func setupMigrationStore(t *testing.T) (*database.Store, int64, int64) {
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
	store, err := database.Open(filepath.Join(dir, "mixgate.db"), enc)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	ctx := context.Background()
	hash, _ := crypto.HashPassword("StrongPass123!")
	adminID, err := store.CreateAdmin(ctx, &models.Admin{
		Username:     "super",
		PasswordHash: hash,
		Role:         models.RoleSuperAdmin,
		CustomPath:   "/super",
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	nodeID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID:        "node-mig-1",
		Name:            "de-target",
		Host:            "198.51.100.40",
		NodeRole:        models.NodeRoleMix,
		CertFingerprint: "fp-mig-1",
		Status:          "online",
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	return store, adminID, nodeID
}

func Test3xUISQLiteMigrationAndConflictPolicies(t *testing.T) {
	store, adminID, nodeID := setupMigrationStore(t)
	ctx := context.Background()

	xuiPath := filepath.Join(t.TempDir(), "x-ui.db")
	db, err := sql.Open("sqlite", xuiPath)
	if err != nil {
		t.Fatalf("create mock x-ui.db: %v", err)
	}
	_, err = db.Exec(`
		CREATE TABLE inbounds (
			id INTEGER PRIMARY KEY,
			tag TEXT,
			remark TEXT,
			protocol TEXT,
			port INTEGER,
			enable INTEGER,
			settings TEXT,
			stream_settings TEXT,
			sniffing TEXT
		);
		CREATE TABLE client_traffics (
			id INTEGER PRIMARY KEY,
			inbound_id INTEGER,
			enable INTEGER,
			email TEXT,
			up INTEGER,
			down INTEGER,
			expiry_time INTEGER,
			total INTEGER
		);
	`)
	if err != nil {
		t.Fatalf("create x-ui tables: %v", err)
	}

	expMs := time.Now().UTC().Add(30 * 24 * time.Hour).UnixMilli()
	vlessSettings := `{"clients":[{"id":"11111111-2222-3333-4444-555555555555","flow":"xtls-rprx-vision","email":"ali","limitIp":2,"totalGB":10737418240,"expiryTime":` + jsonInt64(expMs) + `,"enable":true,"subId":"subali01"}],"decryption":"none"}`
	vlessStream := `{"network":"tcp","security":"reality","realitySettings":{"dest":"www.microsoft.com:443","serverNames":["www.microsoft.com"],"privateKey":"mockpriv","shortIds":["aabb"],"settings":{"publicKey":"mockpub","fingerprint":"chrome"}}}`
	trojanSettings := `{"clients":[{"password":"trojan-secret-pass","email":"ali","limitIp":2,"totalGB":10737418240,"expiryTime":` + jsonInt64(expMs) + `,"enable":true,"subId":"subali01"}]}`
	trojanStream := `{"network":"ws","security":"tls","wsSettings":{"path":"/ws"},"tlsSettings":{"serverName":"cdn.example.com"}}`

	_, _ = db.Exec(`INSERT INTO inbounds VALUES (1, 'in-vless', 'VLESS-Reality', 'vless', 443, 1, ?, ?, '{"enabled":true}')`, vlessSettings, vlessStream)
	_, _ = db.Exec(`INSERT INTO inbounds VALUES (2, 'in-trojan', 'Trojan-WS', 'trojan', 8443, 1, ?, ?, '{"enabled":true}')`, trojanSettings, trojanStream)
	_, _ = db.Exec(`INSERT INTO client_traffics VALUES (1, 1, 1, 'ali', 1000, 2000, ?, 10737418240)`, expMs)
	_, _ = db.Exec(`INSERT INTO client_traffics VALUES (2, 2, 1, 'ali', 500, 1500, ?, 10737418240)`, expMs)
	_, _ = db.Exec(`INSERT INTO client_traffics VALUES (3, 99, 1, 'orphan-ghost', 999, 999, 0, 0)`)
	_ = db.Close()

	parsed, err := Parse3xUISQLite(ctx, xuiPath)
	if err != nil {
		t.Fatalf("Parse3xUISQLite: %v", err)
	}
	if len(parsed.Inbounds) != 2 {
		t.Fatalf("expected 2 inbounds, got %d", len(parsed.Inbounds))
	}
	if len(parsed.Clients) != 1 {
		t.Fatalf("expected 1 merged multi-inbound client, got %d", len(parsed.Clients))
	}
	if parsed.Stats.OrphanedTrafficRows != 1 {
		t.Fatalf("expected 1 orphaned traffic row ignored, got %d", parsed.Stats.OrphanedTrafficRows)
	}
	if parsed.Clients[0].TrafficUsedBytes != 5000 {
		t.Fatalf("expected combined traffic 5000, got %d", parsed.Clients[0].TrafficUsedBytes)
	}
	if len(parsed.Clients[0].Inbounds) != 2 {
		t.Fatalf("expected 2 inbound bindings on ali, got %d", len(parsed.Clients[0].Inbounds))
	}

	report, err := Execute(ctx, store, parsed, ExecuteOptions{
		AdminID:         adminID,
		TargetNodeIDs:   []int64{nodeID},
		ImportMode:      ModeInboundsAndClients,
		ConflictPolicy:  PolicySkip,
		CreateGroupName: "Migrated-3xUI",
	}, nil)
	if err != nil {
		t.Fatalf("Execute 3x-ui migration: %v", err)
	}
	if report.InboundsCreated != 2 || report.ClientsImported != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}

	cl, err := store.GetClientByName(ctx, "ali", 0)
	if err != nil {
		t.Fatalf("get migrated client: %v", err)
	}
	if cl.SubToken != "subali01" || cl.TrafficUsedBytes != 5000 || cl.GroupName != "Migrated-3xUI" {
		t.Fatalf("unexpected migrated client fields: %+v", cl)
	}
	if len(cl.AttachedInbounds) != 2 {
		t.Fatalf("expected 2 attached inbounds on migrated client, got %d", len(cl.AttachedInbounds))
	}
	foundUUID := false
	foundPass := false
	for _, ai := range cl.AttachedInbounds {
		if ai.UUID == "11111111-2222-3333-4444-555555555555" {
			foundUUID = true
		}
		if ai.Password == "trojan-secret-pass" {
			foundPass = true
		}
	}
	if !foundUUID || !foundPass {
		t.Fatalf("original UUID and password were not preserved: %+v", cl.AttachedInbounds)
	}

	reportSkip, err := Execute(ctx, store, parsed, ExecuteOptions{
		AdminID:        adminID,
		TargetNodeIDs:  []int64{nodeID},
		ImportMode:     ModeInboundsAndClients,
		ConflictPolicy: PolicySkip,
	}, nil)
	if err != nil {
		t.Fatalf("re-run skip: %v", err)
	}
	if reportSkip.ClientsSkipped != 1 || reportSkip.InboundsSkipped != 2 {
		t.Fatalf("expected skip policy to skip duplicate client & inbounds, got %+v", reportSkip)
	}

	parsed.Clients[0].TrafficLimitBytes = 99999999999
	reportOver, err := Execute(ctx, store, parsed, ExecuteOptions{
		AdminID:        adminID,
		TargetNodeIDs:  []int64{nodeID},
		ImportMode:     ModeInboundsAndClients,
		ConflictPolicy: PolicyOverwrite,
	}, nil)
	if err != nil {
		t.Fatalf("re-run overwrite: %v", err)
	}
	if reportOver.ClientsOverwritten != 1 {
		t.Fatalf("expected 1 overwritten client, got %+v", reportOver)
	}
	clAfter, _ := store.GetClientByName(ctx, "ali", 0)
	if clAfter.TrafficLimitBytes != 99999999999 {
		t.Fatalf("expected overwritten traffic limit, got %d", clAfter.TrafficLimitBytes)
	}
}

func TestMarzbanPasarGuardSQLiteAndLiveAPIMigration(t *testing.T) {
	store, adminID, nodeID := setupMigrationStore(t)
	ctx := context.Background()

	pgPath := filepath.Join(t.TempDir(), "db.sqlite3")
	db, err := sql.Open("sqlite", pgPath)
	if err != nil {
		t.Fatalf("create mock pasarguard sqlite: %v", err)
	}
	_, err = db.Exec(`
		CREATE TABLE inbounds (id INTEGER PRIMARY KEY, tag TEXT, protocol TEXT, port INTEGER);
		CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, status TEXT, used_traffic INTEGER, data_limit INTEGER, expire INTEGER, on_hold_expire_duration INTEGER, note TEXT, subscription_token TEXT);
		CREATE TABLE proxies (id INTEGER PRIMARY KEY, user_id INTEGER, type TEXT, settings TEXT);
	`)
	if err != nil {
		t.Fatalf("create pg tables: %v", err)
	}
	expSec := time.Now().UTC().Add(15 * 24 * time.Hour).Unix()
	_, _ = db.Exec(`INSERT INTO inbounds VALUES (1, 'PG-VLESS', 'vless', 20443)`)
	_, _ = db.Exec(`INSERT INTO users VALUES (1, 'sara', 'active', 2048, 1073741824, ?, 0, 'vip user', 'pgtoksara')`, expSec)
	_, _ = db.Exec(`INSERT INTO proxies VALUES (1, 1, 'vless', '{"id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","flow":"xtls-rprx-vision"}')`)
	_ = db.Close()

	parsedSQL, err := ParseMarzbanSQLite(ctx, pgPath, SourcePasarGuard)
	if err != nil {
		t.Fatalf("ParseMarzbanSQLite: %v", err)
	}
	if len(parsedSQL.Clients) != 1 || parsedSQL.Clients[0].Username != "sara" || parsedSQL.Clients[0].SubToken != "pgtoksara" {
		t.Fatalf("unexpected pasarguard sqlite result: %+v", parsedSQL)
	}

	repSQL, err := Execute(ctx, store, parsedSQL, ExecuteOptions{
		AdminID:        adminID,
		TargetNodeIDs:  []int64{nodeID},
		ImportMode:     ModeInboundsAndClients,
		ConflictPolicy: PolicySkip,
	}, nil)
	if err != nil || repSQL.ClientsImported != 1 {
		t.Fatalf("execute pasarguard sqlite: %+v err=%v", repSQL, err)
	}

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/admin/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"mock-jwt-token","token_type":"bearer"}`))
		case "/api/inbounds":
			if r.Header.Get("Authorization") != "Bearer mock-jwt-token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"vless":[{"tag":"MZ-VLESS","port":21443}],"trojan":[{"tag":"MZ-TROJAN","port":21843}]}`))
		case "/api/users":
			if r.Header.Get("Authorization") != "Bearer mock-jwt-token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"total": 1,
				"users": []map[string]any{
					{
						"username":         "reza",
						"status":           "active",
						"used_traffic":     4096,
						"data_limit":       5368709120,
						"expire":           expSec,
						"subscription_url": "https://sub.example.com/sub/mzsubreza99",
						"proxies": map[string]any{
							"vless":  map[string]any{"id": "22222222-3333-4444-5555-666666666666"},
							"trojan": map[string]any{"password": "mz-trojan-pass"},
						},
						"inbounds": map[string]any{
							"vless":  []string{"MZ-VLESS"},
							"trojan": []string{"MZ-TROJAN"},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	parsedAPI, err := fetchMarzbanLiveAPIWithClient(ctx, apiSrv.URL, "admin", "pass", SourceMarzban, apiSrv.Client())
	if err != nil {
		t.Fatalf("FetchMarzbanLiveAPI: %v", err)
	}
	if len(parsedAPI.Inbounds) != 2 || len(parsedAPI.Clients) != 1 {
		t.Fatalf("unexpected marzban live API result: %+v", parsedAPI)
	}
	if parsedAPI.Clients[0].SubToken != "mzsubreza99" || len(parsedAPI.Clients[0].Inbounds) != 2 {
		t.Fatalf("unexpected marzban client: %+v", parsedAPI.Clients[0])
	}

	repAPI, err := Execute(ctx, store, parsedAPI, ExecuteOptions{
		AdminID:        adminID,
		TargetNodeIDs:  []int64{nodeID},
		ImportMode:     ModeInboundsAndClients,
		ConflictPolicy: PolicyMerge,
	}, nil)
	if err != nil || repAPI.ClientsImported != 1 {
		t.Fatalf("execute marzban live API: %+v err=%v", repAPI, err)
	}
	reza, err := store.GetClientByName(ctx, "reza", 0)
	if err != nil || len(reza.AttachedInbounds) != 2 {
		t.Fatalf("expected reza with 2 attached inbounds, got %+v err=%v", reza, err)
	}
}

func TestFetchMarzbanLiveAPIRequiresVerifiedHTTPSAndPublicHost(t *testing.T) {
	tests := []struct {
		name       string
		baseURL    string
		insecure   bool
		wantErrSub string
	}{
		{name: "cleartext HTTP", baseURL: "http://panel.example.com", wantErrSub: "HTTPS"},
		{name: "loopback", baseURL: "https://127.0.0.1:8443", wantErrSub: "SSRF"},
		{name: "private address", baseURL: "https://10.0.0.2", wantErrSub: "SSRF"},
		{name: "insecure TLS requested", baseURL: "https://panel.example.com", insecure: true, wantErrSub: "insecure TLS"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := FetchMarzbanLiveAPI(context.Background(), tt.baseURL, "admin", "secret", tt.insecure, SourceMarzban)
			if err == nil || !strings.Contains(err.Error(), tt.wantErrSub) {
				t.Fatalf("FetchMarzbanLiveAPI error = %v, want substring %q", err, tt.wantErrSub)
			}
		})
	}
}

func TestValidateLiveMigrationBaseURL(t *testing.T) {
	tests := []struct {
		baseURL string
		wantErr bool
	}{
		{baseURL: "https://panel.example.com/base/", wantErr: false},
		{baseURL: "http://panel.example.com", wantErr: true},
		{baseURL: "https://user:pass@panel.example.com", wantErr: true},
		{baseURL: "https://panel.example.com/?token=secret", wantErr: true},
		{baseURL: "https://192.168.1.10", wantErr: true},
	}

	for _, tt := range tests {
		got, err := ValidateLiveMigrationBaseURL(tt.baseURL)
		if (err != nil) != tt.wantErr {
			t.Errorf("ValidateLiveMigrationBaseURL(%q) error = %v, wantErr %v", tt.baseURL, err, tt.wantErr)
		}
		if err == nil && got != strings.TrimRight(tt.baseURL, "/") {
			t.Errorf("ValidateLiveMigrationBaseURL(%q) = %q", tt.baseURL, got)
		}
	}
}

func jsonInt64(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
