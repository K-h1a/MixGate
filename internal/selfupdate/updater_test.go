package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSemverAndTrustedURLValidation(t *testing.T) {
	validVersions := []string{"v0.2.0", "v1.0.0", "v2.3.4-rc.1"}
	for _, v := range validVersions {
		if !IsReleaseVersion(v) {
			t.Fatalf("expected %q to be valid release version", v)
		}
		if err := ValidateTargetVersion(v); err != nil {
			t.Fatalf("ValidateTargetVersion(%q) failed: %v", v, err)
		}
	}

	invalidVersions := []string{"", "v0.2.0-dev", "0.2.0", "v0.2.0/../../evil", "https://evil.com/bin", "v1.0.0?x=1", "latest"}
	for _, v := range invalidVersions {
		if IsReleaseVersion(v) {
			t.Fatalf("expected %q to be rejected as release version", v)
		}
		if err := ValidateTargetVersion(v); err == nil {
			t.Fatalf("expected ValidateTargetVersion(%q) to fail", v)
		}
	}

	if _, err := BuildDownloadURL("", "v0.2.0", "bash", "amd64"); err == nil {
		t.Fatalf("expected arbitrary binary name to be rejected")
	}
	u, err := BuildDownloadURL("", "v0.2.0", "node_mix", "amd64")
	if err != nil {
		t.Fatalf("BuildDownloadURL failed: %v", err)
	}
	want := "https://github.com/Mrzinex/MixGate/releases/download/v0.2.0/node_mix-linux-amd64"
	if u != want {
		t.Fatalf("got URL %q, want %q", u, want)
	}
}

func TestApplyUpdateSHA256VerificationAndAtomicSwap(t *testing.T) {
	newPayload := []byte("#!/bin/sh\necho mixgate-v0.2.0\n")
	sumBytes := sha256.Sum256(newPayload)
	validSHA := hex.EncodeToString(sumBytes[:])
	badSHA := strings.Repeat("a", 64)
	menuPayload := []byte("#!/usr/bin/env bash\necho updated-menu\n")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v0.2.0/node_mix-linux-amd64":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(newPayload)
		case "/v0.2.0/node_mix_menu.sh":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(menuPayload)
		case "/v0.2.0/checksums.txt":
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, "%s  node_mix-linux-amd64\n", validSHA)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sums, err := FetchChecksums(context.Background(), srv.Client(), srv.URL, "v0.2.0")
	if err != nil {
		t.Fatalf("FetchChecksums: %v", err)
	}
	if sums["node_mix-linux-amd64"] != validSHA {
		t.Fatalf("unexpected checksum map: %+v", sums)
	}

	dir := t.TempDir()
	exePath := filepath.Join(dir, "node_mix-bin")
	menuPath := filepath.Join(dir, "node_mix")
	origPayload := []byte("original-v0.1.1-binary")
	if err := os.WriteFile(exePath, origPayload, 0o755); err != nil {
		t.Fatalf("write orig exe: %v", err)
	}
	if err := os.WriteFile(menuPath, []byte("#!/usr/bin/env bash\necho old-menu\n"), 0o755); err != nil {
		t.Fatalf("write orig menu: %v", err)
	}

	err = ApplyUpdate(context.Background(), UpdateOptions{
		BinaryName:     "node_mix",
		TargetVersion:  "v0.2.0",
		ExpectedSHA256: badSHA,
		ExecutablePath: exePath,
		MenuScriptPath: menuPath,
		ReleaseBaseURL: srv.URL,
		GOARCH:         "amd64",
		HTTPClient:     srv.Client(),
	})
	if err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("expected sha256 mismatch error, got %v", err)
	}
	afterBad, _ := os.ReadFile(exePath)
	if string(afterBad) != string(origPayload) {
		t.Fatalf("executable must remain untouched on checksum mismatch")
	}

	statuses := make([]string, 0)
	err = ApplyUpdate(context.Background(), UpdateOptions{
		BinaryName:     "node_mix",
		TargetVersion:  "v0.2.0",
		ExpectedSHA256: validSHA,
		ExecutablePath: exePath,
		MenuScriptPath: menuPath,
		ReleaseBaseURL: srv.URL,
		GOARCH:         "amd64",
		HTTPClient:     srv.Client(),
		OnStatus: func(status, _ string) {
			statuses = append(statuses, status)
		},
	})
	if err != nil {
		t.Fatalf("ApplyUpdate valid sha failed: %v", err)
	}

	gotNew, _ := os.ReadFile(exePath)
	if string(gotNew) != string(newPayload) {
		t.Fatalf("expected swapped binary content, got %q", string(gotNew))
	}
	gotBak, _ := os.ReadFile(exePath + ".bak")
	if string(gotBak) != string(origPayload) {
		t.Fatalf("expected .bak backup of original binary, got %q", string(gotBak))
	}
	gotMenu, _ := os.ReadFile(menuPath)
	if string(gotMenu) != string(menuPayload) {
		t.Fatalf("expected updated menu script, got %q", string(gotMenu))
	}
	if len(statuses) != 3 || statuses[0] != StatusDownloading || statuses[1] != StatusVerifying || statuses[2] != StatusRestarting {
		t.Fatalf("unexpected status transitions: %+v", statuses)
	}
}
