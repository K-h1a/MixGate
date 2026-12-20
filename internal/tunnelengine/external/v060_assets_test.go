package external

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRatholeBackhaulGOSTAssetResolution(t *testing.T) {
	cases := []struct {
		arch string
		want string
	}{
		{"amd64", "rathole-x86_64-unknown-linux-gnu.zip"},
		{"arm64", "rathole-aarch64-unknown-linux-musl.zip"},
		{"arm", "rathole-armv7-unknown-linux-musleabihf.zip"},
	}
	for _, tc := range cases {
		got, err := RatholeAssetName(tc.arch)
		if err != nil {
			t.Fatalf("RatholeAssetName(%s): %v", tc.arch, err)
		}
		if got != tc.want {
			t.Fatalf("RatholeAssetName(%s) = %q, want %q", tc.arch, got, tc.want)
		}
	}

	bh, err := BackhaulAssetName("amd64")
	if err != nil || bh != "backhaul_linux_amd64.tar.gz" {
		t.Fatalf("BackhaulAssetName(amd64) = %q, err=%v", bh, err)
	}

	gost, err := GOSTAssetName("v3.2.6", "arm64")
	if err != nil || gost != "gost_3.2.6_linux_arm64.tar.gz" {
		t.Fatalf("GOSTAssetName(arm64) = %q, err=%v", gost, err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/repos/rathole-org/rathole/releases/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v0.5.0",
				"assets": []map[string]string{
					{"name": "rathole-x86_64-unknown-linux-gnu.zip", "browser_download_url": "https://github.com/rathole-org/rathole/releases/download/v0.5.0/rathole-x86_64-unknown-linux-gnu.zip"},
					{"name": "rathole-aarch64-unknown-linux-musl.zip", "browser_download_url": "https://github.com/rathole-org/rathole/releases/download/v0.5.0/rathole-aarch64-unknown-linux-musl.zip"},
					{"name": "rathole-armv7-unknown-linux-musleabihf.zip", "browser_download_url": "https://github.com/rathole-org/rathole/releases/download/v0.5.0/rathole-armv7-unknown-linux-musleabihf.zip"},
				},
			})
		case "/repos/Musixal/Backhaul/releases/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v0.6.5",
				"assets": []map[string]string{
					{"name": "backhaul_linux_amd64.tar.gz", "browser_download_url": "https://github.com/Musixal/Backhaul/releases/download/v0.6.5/backhaul_linux_amd64.tar.gz"},
				},
			})
		case "/repos/go-gost/gost/releases/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v3.2.6",
				"assets": []map[string]string{
					{"name": "gost_3.2.6_linux_amd64.tar.gz", "browser_download_url": "https://github.com/go-gost/gost/releases/download/v3.2.6/gost_3.2.6_linux_amd64.tar.gz"},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	opts := &InstallOptions{
		HTTPClient:       srv.Client(),
		GitHubAPIBaseURL: srv.URL,
	}

	u1, t1, err := BuildEngineDownloadURL(context.Background(), "rathole", "latest", "amd64", opts)
	if err != nil || t1 != "zip" || !strings.HasSuffix(u1, "rathole-x86_64-unknown-linux-gnu.zip") {
		t.Fatalf("rathole amd64 url=%q type=%q err=%v", u1, t1, err)
	}
	u2, t2, err := BuildEngineDownloadURL(context.Background(), "backhaul", "latest", "amd64", opts)
	if err != nil || t2 != "tar.gz" || !strings.HasSuffix(u2, "backhaul_linux_amd64.tar.gz") {
		t.Fatalf("backhaul amd64 url=%q type=%q err=%v", u2, t2, err)
	}
	u3, t3, err := BuildEngineDownloadURL(context.Background(), "gost", "latest", "amd64", opts)
	if err != nil || t3 != "tar.gz" || !strings.HasSuffix(u3, "gost_3.2.6_linux_amd64.tar.gz") {
		t.Fatalf("gost amd64 url=%q type=%q err=%v", u3, t3, err)
	}
}
