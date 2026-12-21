package telegrambot

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"mixgate/internal/crypto"
	"mixgate/internal/database"
)

func TestNightlyBackupScheduleAndSendDocumentPayload(t *testing.T) {
	tehranLoc, err := ParseTimezone("Asia/Tehran")
	if err != nil {
		t.Fatalf("ParseTimezone(Asia/Tehran) failed: %v", err)
	}

	beforeOneAM := time.Date(2026, 12, 18, 0, 59, 0, 0, tehranLoc).UTC()
	due, _, err := ShouldTriggerNightlyBackup(beforeOneAM, "01:00", "Asia/Tehran", "")
	if err != nil || due {
		t.Fatalf("expected NOT due at 00:59 Tehran, got due=%v err=%v", due, err)
	}

	atOneAM := time.Date(2026, 12, 18, 1, 0, 15, 0, tehranLoc).UTC()
	due, today, err := ShouldTriggerNightlyBackup(atOneAM, "01:00", "Asia/Tehran", "")
	if err != nil || !due || today != "2026-12-18" {
		t.Fatalf("expected due at 01:00 Tehran, got due=%v today=%q err=%v", due, today, err)
	}

	dueAgain, _, err := ShouldTriggerNightlyBackup(atOneAM.Add(5*time.Minute), "01:00", "Asia/Tehran", today)
	if err != nil || dueAgain {
		t.Fatalf("must not fire twice on the same date %s", today)
	}

	nextNight := time.Date(2026, 12, 19, 1, 1, 0, 0, tehranLoc).UTC()
	dueNext, nextDay, err := ShouldTriggerNightlyBackup(nextNight, "01:00", "Asia/Tehran", today)
	if err != nil || !dueNext || nextDay != "2026-12-19" {
		t.Fatalf("expected due next night 2026-12-19, got due=%v day=%q err=%v", dueNext, nextDay, err)
	}

	ctx := context.Background()
	dir := t.TempDir()
	key, _ := crypto.LoadOrCreateMasterKey("", filepath.Join(dir, "master.key"))
	enc, _ := crypto.NewEncryptor(key)
	store, err := database.Open(filepath.Join(dir, "sched.db"), enc)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	var mu sync.Mutex
	var uploads int
	var lastCaption string
	var lastFilename string
	var lastSize int
	mockTG := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/sendDocument") {
			_ = r.ParseMultipartForm(16 << 20)
			mu.Lock()
			uploads++
			lastCaption = r.FormValue("caption")
			if f, hdr, err := r.FormFile("document"); err == nil {
				lastFilename = hdr.Filename
				b, _ := io.ReadAll(f)
				lastSize = len(b)
				_ = f.Close()
			}
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer mockTG.Close()

	if err := Save(ctx, store, Settings{
		Enabled:           true,
		BotToken:          "12345:FakeTokenForScheduler",
		ChatIDs:           []string{"-100999888"},
		APIBaseURL:        mockTG.URL,
		AutoBackupEnabled: true,
		BackupTime:        "01:00",
		BackupTimezone:    "Asia/Tehran",
	}); err != nil {
		t.Fatalf("save settings: %v", err)
	}

	svc := New(store, "v0.3.0")
	svc.SetClock(func() time.Time { return beforeOneAM })
	svc.Tick(ctx)
	mu.Lock()
	if uploads != 0 {
		mu.Unlock()
		t.Fatalf("expected 0 uploads before 01:00, got %d", uploads)
	}
	mu.Unlock()

	svc.SetClock(func() time.Time { return atOneAM })
	svc.Tick(ctx)
	svc.Tick(ctx)

	mu.Lock()
	defer mu.Unlock()
	if uploads != 1 {
		t.Fatalf("expected exactly 1 nightly backup upload at 01:00, got %d", uploads)
	}
	if lastFilename != "mixgate-backup-2026-12-18.mgbak" || lastSize == 0 {
		t.Fatalf("unexpected document file %q size=%d", lastFilename, lastSize)
	}
	wantCaption := "MixGate Backup · v0.3.0 (SQLite)\nNodes: 0/0 · Clients: 0"
	if lastCaption != wantCaption {
		t.Fatalf("unexpected backup caption:\ngot:  %q\nwant: %q", lastCaption, wantCaption)
	}
	for _, forbidden := range []string{"Backup Size", "SHA-256", "Timestamp", "🗄", "🏷"} {
		if strings.Contains(lastCaption, forbidden) {
			t.Fatalf("backup caption must not contain %q:\n%s", forbidden, lastCaption)
		}
	}
}
