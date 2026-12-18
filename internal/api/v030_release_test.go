package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"mixgate/internal/version"
)

func execAuthedReq(t *testing.T, handler http.Handler, method, path string, body any, cookies []*http.Cookie, csrf string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rdr = bytes.NewReader(raw)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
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

func TestSystemReleasesFetcherCacheAndUpgradeDowngradeClassification(t *testing.T) {
	env := setupTestEnv(t)
	cookies, csrf := loginAs(t, env.handler, env.superPath, env.superUser, env.superPass)

	var ghCalls atomic.Int32
	mockGH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ghCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/repos/Mrzinex/MixGate/releases"):
			_, _ = w.Write([]byte(`[
				{"tag_name":"v0.5.0","name":"MixGate v0.5.0","published_at":"2026-12-20T00:00:00Z"},
				{"tag_name":"` + version.Version + `","name":"MixGate Current","published_at":"2026-12-18T00:00:00Z"},
				{"tag_name":"v0.2.0","name":"MixGate v0.2.0","published_at":"2026-12-01T00:00:00Z"}
			]`))
		case strings.Contains(r.URL.Path, "/repos/XTLS/Xray-core/releases"):
			_, _ = w.Write([]byte(`[
				{"tag_name":"v26.11.9","name":"Xray v26.11.9","published_at":"2026-12-15T00:00:00Z"},
				{"tag_name":"v25.10.15","name":"Xray v25.10.15","published_at":"2025-10-15T00:00:00Z"}
			]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockGH.Close()

	env.server.SetGitHubAPIBaseURL(mockGH.URL)

	rec1 := execAuthedReq(t, env.handler, http.MethodGet, env.superPath+"/api/system/releases", nil, cookies, csrf)
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200 for /api/system/releases, got %d (%s)", rec1.Code, rec1.Body.String())
	}

	var resp struct {
		CurrentPanelVersion string         `json:"current_panel_version"`
		PanelReleases       []ReleaseEntry `json:"panel_releases"`
		XrayReleases        []ReleaseEntry `json:"xray_releases"`
	}
	if err := json.Unmarshal(rec1.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode releases response: %v", err)
	}
	if resp.CurrentPanelVersion != version.Version {
		t.Fatalf("unexpected current panel version: %q", resp.CurrentPanelVersion)
	}
	if len(resp.PanelReleases) != 3 || len(resp.XrayReleases) != 2 {
		t.Fatalf("unexpected release counts: panel=%d xray=%d", len(resp.PanelReleases), len(resp.XrayReleases))
	}
	if !resp.PanelReleases[0].IsLatest || resp.PanelReleases[0].Direction != "upgrade" {
		t.Fatalf("expected v0.5.0 to be latest + upgrade: %+v", resp.PanelReleases[0])
	}
	if !resp.PanelReleases[1].IsCurrent || resp.PanelReleases[1].Direction != "current" {
		t.Fatalf("expected current version to be marked current: %+v", resp.PanelReleases[1])
	}
	if resp.PanelReleases[2].Direction != "downgrade" {
		t.Fatalf("expected v0.2.0 to be marked downgrade: %+v", resp.PanelReleases[2])
	}

	rec2 := execAuthedReq(t, env.handler, http.MethodGet, env.superPath+"/api/system/releases", nil, cookies, csrf)
	if rec2.Code != http.StatusOK {
		t.Fatalf("second cached fetch failed: %d", rec2.Code)
	}
	if ghCalls.Load() != 2 {
		t.Fatalf("expected cached releases to avoid re-fetching GitHub (2 calls total), got %d", ghCalls.Load())
	}

	recBadVer := execAuthedReq(t, env.handler, http.MethodPost, env.superPath+"/api/system/panel-version", map[string]string{
		"version": "not-a-valid-version",
	}, cookies, csrf)
	if recBadVer.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid panel version, got %d", recBadVer.Code)
	}

	recBadXray := execAuthedReq(t, env.handler, http.MethodPost, env.superPath+"/api/nodes/xray-version-all", map[string]string{
		"version": "bad;tag",
	}, cookies, csrf)
	if recBadXray.Code != http.StatusBadRequest && recBadXray.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 400 or 503 on invalid xray version, got %d", recBadXray.Code)
	}
}
