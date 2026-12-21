package telegrambot

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"mixgate/internal/backup"
	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/events"
	"mixgate/internal/models"
)

type recordedTelegramCall struct {
	Method   string
	ChatID   string
	Text     string
	Caption  string
	Filename string
	DocBytes []byte
}

func TestTelegramDailyReportAlertDeduplicationAndEncryptedBackupUpload(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key, err := crypto.LoadOrCreateMasterKey("", filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("master key: %v", err)
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("encryptor: %v", err)
	}
	store, err := database.Open(filepath.Join(dir, "tg.db"), enc)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	var mu sync.Mutex
	calls := make([]recordedTelegramCall, 0)

	mockTG := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var rec recordedTelegramCall
		switch {
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			rec.Method = "sendMessage"
			var body struct {
				ChatID string `json:"chat_id"`
				Text   string `json:"text"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			rec.ChatID = body.ChatID
			rec.Text = body.Text
		case strings.HasSuffix(r.URL.Path, "/sendDocument"):
			rec.Method = "sendDocument"
			if err := r.ParseMultipartForm(16 << 20); err == nil {
				rec.ChatID = r.FormValue("chat_id")
				rec.Caption = r.FormValue("caption")
				file, hdr, fErr := r.FormFile("document")
				if fErr == nil {
					rec.Filename = hdr.Filename
					rec.DocBytes, _ = io.ReadAll(file)
					_ = file.Close()
				}
			}
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		mu.Lock()
		calls = append(calls, rec)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":1}}`))
	}))
	defer mockTG.Close()

	passHash, _ := crypto.HashPassword("AdminPass123!")
	adminID, _ := store.CreateAdmin(ctx, &models.Admin{
		Username:     "admin",
		PasswordHash: passHash,
		Role:         models.RoleSuperAdmin,
		CustomPath:   "/mg-tg",
		Enabled:      true,
	})
	mixNodeID, _ := store.CreateNode(ctx, &models.Node{
		NodeUUID: "mix-1",
		Name:     "de-mix-1",
		Host:     "198.51.100.1",
		NodeRole: models.NodeRoleMix,
		Status:   "online",
		CPUUsage: 34,
		RAMUsage: 52,
	})
	mixelNodeID, _ := store.CreateNode(ctx, &models.Node{
		NodeUUID: "mixel-1",
		Name:     "ir-mixel-1",
		Host:     "203.0.113.1",
		NodeRole: models.NodeRoleMixel,
		Status:   "online",
	})
	createdTun, err := store.CreateTunnel(ctx, &models.Tunnel{
		Name:          "ir-to-de",
		IranNodeID:    mixelNodeID,
		ForeignNodeID: mixNodeID,
		Mode:          "tcp_mux",
		Protocol:      "udp",
		ListenPort:    40000,
		TargetPort:    51820,
		TransportPort: 41000,
		MTU:           1280,
		KeepaliveSec:  20,
		Status:        "up",
		Enabled:       true,
	})
	if err != nil {
		t.Fatalf("create tunnel: %v", err)
	}
	if err := store.UpdateTunnelTelemetry(ctx, createdTun.ID, "up", 42.5, 0, 1024, 2048, ""); err != nil {
		t.Fatalf("update tunnel telemetry: %v", err)
	}
	inbID, err := store.CreateInbound(ctx, &models.Inbound{
		NodeID:       mixNodeID,
		Tag:          "vless-de",
		Protocol:     "vless",
		Engine:       "xray",
		ListenPort:   443,
		SettingsJSON: `{}`,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	clientID, err := store.CreateClient(ctx, &models.Client{
		AdminID:          adminID,
		InboundID:        inbID,
		EmailOrName:      "tg_customer_1",
		SubToken:         "tok_tg_1",
		ConfigJSON:       `{}`,
		TrafficUsedBytes: 5368709120,
		Enabled:          true,
	})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	_, _, _ = store.ApplyClientTelemetry(ctx, clientID, 0, 0, true, nil)

	err = Save(ctx, store, Settings{
		Enabled:             true,
		BotToken:            "999888777:AAFakeBotTokenForUnitTests",
		ChatIDs:             []string{"-100123456789"},
		APIBaseURL:          mockTG.URL,
		DailyReportEnabled:  true,
		DailyReportTime:     "09:00",
		DailyReportTimezone: "+03:30",
		BackupEnabled:       true,
		BackupIntervalHours: 24,
		AlertsNodeStatus:    true,
		AlertsTunnelStatus:  true,
		AlertsSecurityBan:   true,
		AlertsClientLimits:  true,
	})
	if err != nil {
		t.Fatalf("save telegram settings: %v", err)
	}

	svc := New(store, "0.6.0")
	svc.SetCooldown(5 * time.Minute)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	svc.SetClock(func() time.Time { return now })

	if err := svc.SendReport(ctx, true); err != nil {
		t.Fatalf("SendReport failed: %v", err)
	}

	mu.Lock()
	if len(calls) != 1 || calls[0].Method != "sendMessage" {
		mu.Unlock()
		t.Fatalf("expected 1 sendMessage call, got %+v", calls)
	}
	reportText := calls[0].Text
	mu.Unlock()

	for _, mustContain := range []string{"MixGate Daily Report", "de-mix-1", "ir-mixel-1", "5.00 GiB", "Avg RTT 42.5 ms"} {
		if !strings.Contains(reportText, mustContain) {
			t.Fatalf("daily report missing %q:\n%s", mustContain, reportText)
		}
	}

	offlineEvent := events.Event{
		Type:    events.NodeOffline,
		Key:     "node-1",
		Title:   "Node offline",
		Message: "Node de-mix-1 disconnected",
		At:      now,
	}
	svc.HandleEvent(offlineEvent)
	svc.HandleEvent(offlineEvent)

	mu.Lock()
	countAfterDup := len(calls)
	mu.Unlock()
	if countAfterDup != 2 {
		t.Fatalf("expected duplicate alert within cooldown to be suppressed (total 2 calls), got %d", countAfterDup)
	}

	now = now.Add(6 * time.Minute)
	svc.HandleEvent(offlineEvent)
	mu.Lock()
	countAfterCooldown := len(calls)
	mu.Unlock()
	if countAfterCooldown != 3 {
		t.Fatalf("expected alert after cooldown expiry to be delivered (total 3 calls), got %d", countAfterCooldown)
	}

	if err := svc.SendBackup(ctx); err != nil {
		t.Fatalf("SendBackup failed: %v", err)
	}
	mu.Lock()
	if len(calls) != 4 || calls[3].Method != "sendDocument" {
		mu.Unlock()
		t.Fatalf("expected sendDocument on call 4, got %+v", calls)
	}
	docCall := calls[3]
	mu.Unlock()

	if !strings.HasPrefix(docCall.Filename, "mixgate-backup-") || !strings.HasSuffix(docCall.Filename, ".mgbak") {
		t.Fatalf("expected mixgate-backup-YYYY-MM-DD.mgbak filename, got %q", docCall.Filename)
	}
	wantCaption := "MixGate Backup · 0.6.0 (SQLite)\nNodes: 2/2 · Clients: 1"
	if docCall.Caption != wantCaption {
		t.Fatalf("unexpected backup caption: got %q want %q", docCall.Caption, wantCaption)
	}
	if _, openErr := backup.Open(store.Encryptor(), "", docCall.DocBytes); openErr != nil {
		t.Fatalf("uploaded .mgbak failed decryption verification: %v", openErr)
	}

	logs, err := store.ListNotificationLogs(ctx, models.NotifyChannelTelegram, 20)
	if err != nil || len(logs) < 3 {
		t.Fatalf("expected telegram notification logs recorded, got %d (err=%v)", len(logs), err)
	}
}
