package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMenuScriptSHA256VerificationRejectsTamperedScript(t *testing.T) {
	original := "#!/usr/bin/env bash\necho original-safe-menu\n"
	validUpdate := "#!/usr/bin/env bash\necho valid-v060-menu\n"
	tampered := "#!/usr/bin/env bash\necho pwned-tampered-menu\n"

	validSum := sha256.Sum256([]byte(validUpdate))
	validHex := hex.EncodeToString(validSum[:])

	dir := t.TempDir()
	menuPath := filepath.Join(dir, "node_mix")
	if err := os.WriteFile(menuPath, []byte(original), 0o755); err != nil {
		t.Fatalf("write original menu: %v", err)
	}

	serveTampered := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveTampered {
			_, _ = w.Write([]byte(tampered))
			return
		}
		_, _ = w.Write([]byte(validUpdate))
	}))
	defer srv.Close()

	if err := UpdateMenuScriptVerified(context.Background(), srv.Client(), srv.URL+"/node_mix_menu.sh", menuPath, ""); err == nil {
		t.Fatal("expected missing checksum to fail")
	}
	got, _ := os.ReadFile(menuPath)
	if string(got) != original {
		t.Fatalf("menu script was modified despite missing checksum: %q", string(got))
	}

	if err := UpdateMenuScriptVerified(context.Background(), srv.Client(), srv.URL+"/node_mix_menu.sh", menuPath, validHex); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("expected sha256 mismatch error for tampered script, got: %v", err)
	}
	got, _ = os.ReadFile(menuPath)
	if string(got) != original {
		t.Fatalf("menu script was overwritten despite tampered content: %q", string(got))
	}

	serveTampered = false
	if err := UpdateMenuScriptVerified(context.Background(), srv.Client(), srv.URL+"/node_mix_menu.sh", menuPath, validHex); err != nil {
		t.Fatalf("expected valid script with matching sha256 to succeed, got: %v", err)
	}
	got, _ = os.ReadFile(menuPath)
	if string(got) != validUpdate {
		t.Fatalf("expected menu script to be atomically updated, got: %q", string(got))
	}
}
