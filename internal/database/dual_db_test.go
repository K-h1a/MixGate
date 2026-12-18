package database

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mixgate/internal/crypto"
	"mixgate/internal/models"
)

func TestPostgresDialectTranslator(t *testing.T) {
	q := "SELECT * FROM clients WHERE email = ? AND note != 'why?' AND id = ?"
	got := TranslateQuery(EnginePostgres, q)
	want := "SELECT * FROM clients WHERE email = $1 AND note != 'why?' AND id = $2"
	if got != want {
		t.Fatalf("TranslateQuery mismatch:\ngot:  %s\nwant: %s", got, want)
	}

	ign := TranslateQuery(EnginePostgres, "INSERT OR IGNORE INTO settings (key, value_enc) VALUES (?, ?)")
	if !strings.Contains(ign, "INSERT INTO settings") || !strings.Contains(ign, "ON CONFLICT DO NOTHING") || !strings.Contains(ign, "$1") || !strings.Contains(ign, "$2") {
		t.Fatalf("unexpected INSERT OR IGNORE translation: %s", ign)
	}

	ddl := `
PRAGMA foreign_keys = ON;
CREATE TABLE sample (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    score REAL NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT OR IGNORE INTO sample (score) VALUES (1.5);
`
	stmts := TranslateDDLToPostgres(ddl)
	if len(stmts) != 2 {
		t.Fatalf("expected 2 translated DDL statements (PRAGMA skipped), got %d: %+v", len(stmts), stmts)
	}
	if !strings.Contains(stmts[0], "BIGSERIAL PRIMARY KEY") {
		t.Fatalf("expected BIGSERIAL PRIMARY KEY in: %s", stmts[0])
	}
	if !strings.Contains(stmts[0], "DOUBLE PRECISION") {
		t.Fatalf("expected DOUBLE PRECISION in: %s", stmts[0])
	}
	if strings.Contains(strings.ToUpper(stmts[0]), "DATETIME") {
		t.Fatalf("DATETIME should be translated to TEXT: %s", stmts[0])
	}
	if !strings.Contains(stmts[1], "ON CONFLICT DO NOTHING") {
		t.Fatalf("expected ON CONFLICT DO NOTHING in: %s", stmts[1])
	}
}

func TestMigrateDatabaseRoundTripAndDeltaTelemetry(t *testing.T) {
	dir := t.TempDir()
	key, err := crypto.LoadOrCreateMasterKey("", filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("master key: %v", err)
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("encryptor: %v", err)
	}

	src, err := Open(filepath.Join(dir, "src.db"), enc)
	if err != nil {
		t.Fatalf("open src: %v", err)
	}
	defer src.Close()

	ctx := context.Background()
	adminID, err := src.CreateAdmin(ctx, &models.Admin{
		Username:     "root",
		PasswordHash: "hash",
		Role:         models.RoleSuperAdmin,
		CustomPath:   "/mg-root",
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	nodeID, err := src.CreateNode(ctx, &models.Node{
		NodeUUID: "node-1",
		Name:     "Local Server",
		Host:     "1.2.3.4",
		NodeRole: models.NodeRoleMix,
		Status:   "online",
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inbID, err := src.CreateInbound(ctx, &models.Inbound{
		NodeID:       nodeID,
		Tag:          "vless-reality",
		Protocol:     "vless",
		Engine:       "xray",
		ListenPort:   24443,
		SettingsJSON: `{"decryption":"none"}`,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	clientID, err := src.CreateClient(ctx, &models.Client{
		AdminID:           adminID,
		InboundID:         inbID,
		EmailOrName:       "alice",
		SubToken:          "sub-alice-001",
		ConfigJSON:        `{"uuid":"11111111-2222-3333-4444-555555555555"}`,
		TrafficLimitBytes: 10000,
		OnHold:            true,
		OnHoldDurationSec: 86400 * 30,
		MaxDevices:        2,
		Enabled:           true,
	})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	now := time.Now().UTC()
	delta1, disabled1, _, _, err := src.ApplyClientInboundDeltaTelemetry(ctx, clientID, inbID, 1500, 500, true, []string{"1.2.3.4"}, &now)
	if err != nil || delta1 != 2000 || disabled1 {
		t.Fatalf("delta 1 failed: delta=%d disabled=%v err=%v", delta1, disabled1, err)
	}
	delta2, disabled2, _, _, err := src.ApplyClientInboundDeltaTelemetry(ctx, clientID, inbID, 1500, 500, true, []string{"1.2.3.4", "5.6.7.8"}, &now)
	if err != nil || delta2 != 2000 || disabled2 {
		t.Fatalf("delta 2 failed: delta=%d disabled=%v err=%v", delta2, disabled2, err)
	}

	cl, err := src.GetClientByID(ctx, clientID)
	if err != nil {
		t.Fatalf("reload client: %v", err)
	}
	if cl.TrafficUsedBytes != 4000 || cl.DownloadBytes != 3000 || cl.UploadBytes != 1000 {
		t.Fatalf("unexpected traffic accounting: used=%d down=%d up=%d", cl.TrafficUsedBytes, cl.DownloadBytes, cl.UploadBytes)
	}
	if cl.FirstConnectedAt == nil || cl.ExpiryTime == nil {
		t.Fatalf("expected on_hold client to activate expiry on first byte > 0")
	}
	if len(cl.OnlineIPs) != 2 {
		t.Fatalf("expected 2 online IPs, got %v", cl.OnlineIPs)
	}
	if len(cl.AttachedInbounds) != 1 || cl.AttachedInbounds[0].DownloadBytes != 3000 || cl.AttachedInbounds[0].UploadBytes != 1000 {
		t.Fatalf("expected per-inbound upload/download tracking, got %+v", cl.AttachedInbounds)
	}

	_, disabled3, reason3, _, err := src.ApplyClientInboundDeltaTelemetry(ctx, clientID, inbID, 6000, 0, true, []string{"1.2.3.4"}, &now)
	if err != nil || !disabled3 || reason3 != "quota_reached" {
		t.Fatalf("expected quota enforcement disable, got disabled=%v reason=%q err=%v", disabled3, reason3, err)
	}

	dst, err := Open(filepath.Join(dir, "dst.db"), enc)
	if err != nil {
		t.Fatalf("open dst: %v", err)
	}
	defer dst.Close()

	report, err := MigrateDatabase(ctx, src, dst)
	if err != nil {
		t.Fatalf("MigrateDatabase failed: %v", err)
	}
	if report.Tables["admins"] != 1 || report.Tables["nodes"] != 1 || report.Tables["inbounds"] != 1 || report.Tables["clients"] != 1 {
		t.Fatalf("unexpected migration table counts: %+v", report.Tables)
	}

	migratedClient, err := dst.GetClientByID(ctx, clientID)
	if err != nil {
		t.Fatalf("get migrated client: %v", err)
	}
	if migratedClient.EmailOrName != "alice" || migratedClient.TrafficUsedBytes != 10000 || migratedClient.DownloadBytes != 9000 || migratedClient.UploadBytes != 1000 {
		t.Fatalf("migrated client data mismatch: %+v", migratedClient)
	}
}
