package api

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mixgate/internal/config"
	"mixgate/internal/models"
	"mixgate/internal/subserver"
)

func TestXrayReleasesRateLimitEmptyAndTruncatedFallbackToAtomAndStaleCache(t *testing.T) {
	env := setupTestEnv(t)
	cookies, csrf := loginAs(t, env.handler, env.superPath, env.superUser, env.superPass)

	var mode atomic.Int32
	mockGH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		curMode := mode.Load()
		if strings.HasSuffix(r.URL.Path, "/releases.atom") {
			if curMode == 3 {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			w.Header().Set("Content-Type", "application/atom+xml")
			if strings.Contains(r.URL.Path, "Xray-core") {
				_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Release notes from Xray-core</title>
  <entry>
    <id>tag:github.com,2008:Repository/1/v26.12.1</id>
    <updated>2026-12-10T10:00:00Z</updated>
    <link rel="alternate" type="text/html" href="https://github.com/XTLS/Xray-core/releases/tag/v26.12.1"/>
    <title>Xray-core v26.12.1</title>
  </entry>
  <entry>
    <id>tag:github.com,2008:Repository/1/v25.10.15</id>
    <updated>2025-10-15T10:00:00Z</updated>
    <link rel="alternate" type="text/html" href="https://github.com/XTLS/Xray-core/releases/tag/v25.10.15"/>
    <title>Xray-core v25.10.15</title>
  </entry>
</feed>`))
				return
			}
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>tag:github.com,2008:Repository/2/v0.4.1</id>
    <updated>2026-12-19T00:00:00Z</updated>
    <link rel="alternate" type="text/html" href="https://github.com/Mrzinex/MixGate/releases/tag/v0.4.1"/>
    <title>MixGate v0.4.1</title>
  </entry>
</feed>`))
			return
		}

		if strings.Contains(r.URL.Path, "/tags") {
			w.WriteHeader(http.StatusForbidden)
			return
		}

		switch curMode {
		case 0:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"API rate limit exceeded"}`))
		case 1:
			w.WriteHeader(http.StatusOK)
		case 2:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[{"tag_name":"v26.1.1","name":"truncated`))
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer mockGH.Close()

	env.server.SetGitHubAPIBaseURL(mockGH.URL)
	env.server.SetGitHubWebBaseURL(mockGH.URL)

	for _, tc := range []struct {
		name string
		mode int32
	}{
		{name: "rate_limit_403_atom_fallback", mode: 0},
		{name: "empty_body_atom_fallback", mode: 1},
		{name: "truncated_json_atom_fallback", mode: 2},
		{name: "all_down_stale_cache_fallback", mode: 3},
	} {
		mode.Store(tc.mode)
		rec := execAuthedReq(t, env.handler, http.MethodGet, env.superPath+"/api/system/releases?refresh=true", nil, cookies, csrf)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: expected 200, got %d (%s)", tc.name, rec.Code, rec.Body.String())
		}
		var resp struct {
			Panel         []ReleaseEntry `json:"panel"`
			Xray          []ReleaseEntry `json:"xray"`
			PanelReleases []ReleaseEntry `json:"panel_releases"`
			XrayReleases  []ReleaseEntry `json:"xray_releases"`
			Error         string         `json:"error"`
			XrayError     string         `json:"xray_error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("%s: response must always be valid JSON, got error: %v", tc.name, err)
		}
		if len(resp.XrayReleases) != 2 || resp.XrayReleases[0].TagName != "v26.12.1" {
			t.Fatalf("%s: expected 2 xray releases from Atom/stale cache, got %+v", tc.name, resp.XrayReleases)
		}
		if len(resp.Panel) != 1 || len(resp.Xray) != 2 {
			t.Fatalf("%s: expected panel/xray compat keys populated, got panel=%d xray=%d", tc.name, len(resp.Panel), len(resp.Xray))
		}
		if resp.XrayError != "" {
			t.Fatalf("%s: expected no xray_error when fallback succeeded, got %q", tc.name, resp.XrayError)
		}
	}
}

func TestAllSixSubThemesAndCustomHTMLTemplateLifecycle(t *testing.T) {
	ctx := context.Background()
	srv, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")

	nodeID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID: "sub-v041-node",
		Name:     "de-sub-node",
		Host:     "198.51.100.90",
		NodeRole: models.NodeRoleMix,
		Status:   "online",
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inbRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", cookies, csrf, map[string]any{
		"node_id":     nodeID,
		"tag":         "vless-sub-test",
		"protocol":    "vless",
		"listen_port": 443,
		"settings": map[string]any{
			"decryption": "none",
			"flow":       "xtls-rprx-vision",
			"stream": map[string]any{
				"network":  "raw",
				"security": "reality",
				"reality": map[string]any{
					"dest":         "www.microsoft.com:443",
					"server_names": []string{"www.microsoft.com"},
					"short_ids":    []string{"11223344"},
				},
			},
		},
		"enabled": true,
	})
	if inbRec.Code != http.StatusCreated {
		t.Fatalf("create inbound: %d %s", inbRec.Code, inbRec.Body.String())
	}
	var inbResp struct {
		Inbound models.Inbound `json:"inbound"`
	}
	_ = json.Unmarshal(inbRec.Body.Bytes(), &inbResp)

	exp := time.Now().UTC().Add(15 * 24 * time.Hour)
	clRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/clients", cookies, csrf, map[string]any{
		"inbound_id":          inbResp.Inbound.ID,
		"email_or_name":       `alice<script>alert(1)</script>`,
		"traffic_limit_bytes": int64(20 * 1024 * 1024 * 1024),
		"expiry_time":         exp.Format(time.RFC3339),
		"max_devices":         2,
		"enabled":             true,
	})
	if clRec.Code != http.StatusCreated {
		t.Fatalf("create client: %d %s", clRec.Code, clRec.Body.String())
	}
	var clResp struct {
		Client models.Client `json:"client"`
	}
	_ = json.Unmarshal(clRec.Body.Bytes(), &clResp)
	client := clResp.Client

	subSrv := subserver.New(subserver.Options{
		Host:     "127.0.0.1",
		Port:     2096,
		Store:    store,
		Config:   &config.Config{SubPort: 2096, PublicIP: "203.0.113.55"},
		Exporter: srv,
	})
	subHandler := subSrv.Handler()

	allThemes := []string{
		subserver.ThemeLiquidGlass,
		subserver.ThemeAuroraNeon,
		subserver.ThemeCyberGrid,
		subserver.ThemeMinimalPearl,
		subserver.ThemeObsidianGold,
		subserver.ThemeSunsetWave,
	}
	for _, theme := range allThemes {
		_ = store.SetSetting(ctx, "sub_theme", theme, false)
		req := httptest.NewRequest(http.MethodGet, "/sub/"+client.SubToken+"?format=html", nil)
		req.Header.Set("Accept", "text/html")
		rec := httptest.NewRecorder()
		subHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("theme %s expected 200, got %d", theme, rec.Code)
		}
		html := rec.Body.String()
		for _, want := range []string{
			`data-theme="` + theme + `"`,
			"V2rayNG",
			"Streisand",
			"Hiddify",
			"Happ",
			"Clash",
			"WireGuard",
			"AmneziaWG",
			"mg-countdown",
			"mg-qr-modal",
			"ring-fill",
		} {
			if !strings.Contains(html, want) {
				t.Fatalf("theme %s HTML missing expected element %q", theme, want)
			}
		}
		if strings.Contains(html, "<script>alert(1)</script>") {
			t.Fatalf("theme %s did not escape XSS payload in username", theme)
		}
	}

	starterRec := execAuthedReq(t, handler, http.MethodGet, superPath+"/api/settings/sub-template/starter", nil, cookies, csrf)
	if starterRec.Code != http.StatusOK {
		t.Fatalf("starter download expected 200, got %d", starterRec.Code)
	}
	if !strings.Contains(starterRec.Header().Get("Content-Disposition"), "mixgate-sub-starter.html") {
		t.Fatalf("unexpected starter Content-Disposition: %q", starterRec.Header().Get("Content-Disposition"))
	}
	starterBody := starterRec.Body.String()
	for _, tplVar := range []string{
		"{{.Username}}", "{{.Status}}", "{{.TrafficUsed}}", "{{.TrafficLimit}}",
		"{{.TrafficRemaining}}", "{{.TrafficPercent}}", "{{.UploadBytes}}", "{{.DownloadBytes}}",
		"{{.ExpiryDate}}", "{{.DaysLeft}}", "{{.SubURL}}", "{{.PanelTitle}}",
		"{{.Lang}}", "{{.Dir}}", "{{range .Configs}}", "{{.ConfigsJSON}}",
	} {
		if !strings.Contains(starterBody, tplVar) {
			t.Fatalf("starter HTML missing variable %q", tplVar)
		}
	}

	badRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/settings/sub-template", cookies, csrf, map[string]any{
		"html": "<html><body>{{.Username</body></html>",
	})
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid Go html/template syntax, got %d (%s)", badRec.Code, badRec.Body.String())
	}

	customHTML := `<!doctype html><html lang="{{.Lang}}" dir="{{.Dir}}"><body><h1>CUSTOM-TPL:{{.PanelTitle}}</h1><div id="u">{{.Username}}</div><div>{{.Status}}|{{.TrafficUsed}}|{{.TrafficLimit}}|{{.TrafficRemaining}}|{{.TrafficPercent}}|{{.UploadBytes}}|{{.DownloadBytes}}|{{.ExpiryDate}}|{{.DaysLeft}}|{{.SubURL}}</div>{{range .Configs}}<p>{{.Name}}|{{.Protocol}}|{{.URI}}|{{.Host}}|{{.Port}}</p>{{end}}<script>var c={{.ConfigsJSON}};</script></body></html>`
	var mpBuf bytes.Buffer
	mpWriter := multipart.NewWriter(&mpBuf)
	part, err := mpWriter.CreateFormFile("file", "my-custom.html")
	if err != nil {
		t.Fatalf("create multipart form file: %v", err)
	}
	_, _ = part.Write([]byte(customHTML))
	_ = mpWriter.Close()

	upReq := httptest.NewRequest(http.MethodPost, superPath+"/api/settings/sub-template", &mpBuf)
	upReq.Header.Set("Content-Type", mpWriter.FormDataContentType())
	upReq.Header.Set("X-CSRF-Token", csrf)
	for _, c := range cookies {
		upReq.AddCookie(c)
	}
	upRec := httptest.NewRecorder()
	handler.ServeHTTP(upRec, upReq)
	if upRec.Code != http.StatusOK {
		t.Fatalf("multipart custom template upload failed: %d %s", upRec.Code, upRec.Body.String())
	}

	subCustomReq := httptest.NewRequest(http.MethodGet, "/sub/"+client.SubToken+"?format=html", nil)
	subCustomReq.Header.Set("Accept", "text/html")
	subCustomRec := httptest.NewRecorder()
	subHandler.ServeHTTP(subCustomRec, subCustomReq)
	if subCustomRec.Code != http.StatusOK {
		t.Fatalf("custom sub page render failed: %d", subCustomRec.Code)
	}
	renderedCustom := subCustomRec.Body.String()
	if !strings.Contains(renderedCustom, "CUSTOM-TPL:") {
		t.Fatalf("expected custom HTML template to be rendered, got:\n%s", renderedCustom)
	}
	if strings.Contains(renderedCustom, "<script>alert(1)</script>") {
		t.Fatalf("custom HTML template failed to auto-escape XSS payload in Username")
	}
	if !strings.Contains(renderedCustom, "alice&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("expected escaped username in custom HTML template, got:\n%s", renderedCustom)
	}

	for _, prevTheme := range []string{"liquid-glass", "cyber-grid", "custom"} {
		prevRec := execAuthedReq(t, handler, http.MethodGet, superPath+"/api/settings/sub-template/preview?theme="+prevTheme, nil, cookies, csrf)
		if prevRec.Code != http.StatusOK {
			t.Fatalf("preview %s expected 200, got %d (%s)", prevTheme, prevRec.Code, prevRec.Body.String())
		}
		if prevRec.Header().Get("X-Frame-Options") != "SAMEORIGIN" {
			t.Fatalf("preview %s expected X-Frame-Options SAMEORIGIN, got %q", prevTheme, prevRec.Header().Get("X-Frame-Options"))
		}
	}

	delRec := execAuthedReq(t, handler, http.MethodDelete, superPath+"/api/settings/sub-template", nil, cookies, csrf)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete custom template expected 200, got %d (%s)", delRec.Code, delRec.Body.String())
	}

	afterResetReq := httptest.NewRequest(http.MethodGet, "/sub/"+client.SubToken+"?format=html", nil)
	afterResetReq.Header.Set("Accept", "text/html")
	afterResetRec := httptest.NewRecorder()
	subHandler.ServeHTTP(afterResetRec, afterResetReq)
	if afterResetRec.Code != http.StatusOK || strings.Contains(afterResetRec.Body.String(), "CUSTOM-TPL:") {
		t.Fatalf("expected sub page to revert to built-in theme after reset")
	}
}
