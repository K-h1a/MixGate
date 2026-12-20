package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"mixgate/internal/agenthub"
	"mixgate/internal/models"
	"mixgate/internal/pki"
	"mixgate/internal/subserver"
)

func TestDeviceLimitDoesNotDuplicateSubConfigsOrWGPeers(t *testing.T) {
	srv, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")

	nodeID, err := store.CreateNode(context.Background(), &models.Node{
		NodeUUID: "v060-devlimit-node", Name: "v060-node", Host: "198.51.100.77", Status: "online",
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	wgRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", cookies, csrf, map[string]any{
		"node_id": nodeID, "tag": "wg-v060", "protocol": "wireguard", "listen_port": 51830, "enabled": true,
	})
	if wgRec.Code != http.StatusCreated {
		t.Fatalf("create wg inbound (%d): %s", wgRec.Code, wgRec.Body.String())
	}
	var wgInb struct {
		Inbound models.Inbound `json:"inbound"`
	}
	_ = json.Unmarshal(wgRec.Body.Bytes(), &wgInb)

	vlessRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", cookies, csrf, map[string]any{
		"node_id": nodeID, "tag": "vless-v060", "protocol": "vless", "listen_port": 44390, "enabled": true,
	})
	if vlessRec.Code != http.StatusCreated {
		t.Fatalf("create vless inbound (%d): %s", vlessRec.Code, vlessRec.Body.String())
	}
	var vlessInb struct {
		Inbound models.Inbound `json:"inbound"`
	}
	_ = json.Unmarshal(vlessRec.Body.Bytes(), &vlessInb)

	clRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/clients", cookies, csrf, map[string]any{
		"inbound_ids":   []int64{wgInb.Inbound.ID, vlessInb.Inbound.ID},
		"email_or_name": "devlimit10-user",
		"max_devices":   10,
		"enabled":       true,
	})
	if clRec.Code != http.StatusCreated {
		t.Fatalf("create client (%d): %s", clRec.Code, clRec.Body.String())
	}
	var clResp struct {
		Client models.Client `json:"client"`
	}
	_ = json.Unmarshal(clRec.Body.Bytes(), &clResp)

	expRec := doAuthedJSON(handler, http.MethodGet, fmt.Sprintf("%s/api/clients/%d/export", superPath, clResp.Client.ID), cookies, csrf, nil)
	if expRec.Code != http.StatusOK {
		t.Fatalf("export client (%d): %s", expRec.Code, expRec.Body.String())
	}
	var expData struct {
		Configs []exportedConfigItem `json:"configs"`
	}
	_ = json.Unmarshal(expRec.Body.Bytes(), &expData)

	wgCount := 0
	vlessCount := 0
	for _, c := range expData.Configs {
		if strings.Contains(c.Content, "[Interface]") {
			wgCount++
		}
		if strings.HasPrefix(c.ShareURI, "vless://") || strings.HasPrefix(c.Content, "vless://") {
			vlessCount++
		}
	}
	if wgCount != 1 {
		t.Fatalf("expected exactly 1 WireGuard config for device_limit=10, got %d", wgCount)
	}
	if vlessCount != 1 {
		t.Fatalf("expected exactly 1 VLESS config for device_limit=10, got %d", vlessCount)
	}

	subSrv := subserver.New(subserver.Options{
		Host: "127.0.0.1", Port: 2096, Store: store, Config: srv.cfg, Exporter: srv,
	})
	subReq := httptest.NewRequest(http.MethodGet, "/sub/"+clResp.Client.SubToken+"?format=plain", nil)
	subReq.Header.Set("User-Agent", "v2rayN/6.0")
	subRec := httptest.NewRecorder()
	subSrv.Handler().ServeHTTP(subRec, subReq)
	if subRec.Code != http.StatusOK {
		t.Fatalf("sub endpoint failed (%d): %s", subRec.Code, subRec.Body.String())
	}
	rawBody := strings.TrimSpace(subRec.Body.String())
	if decoded, decErr := base64.StdEncoding.DecodeString(rawBody); decErr == nil {
		rawBody = strings.TrimSpace(string(decoded))
	}
	lines := strings.Split(rawBody, "\n")
	vlessSubLines := 0
	for _, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "vless://") {
			vlessSubLines++
		}
	}
	if vlessSubLines != 1 {
		t.Fatalf("expected exactly 1 vless:// line in /sub/:token for device_limit=10, got %d (%q)", vlessSubLines, subRec.Body.String())
	}
}

func TestDashboardStatsTCPUDPAndLiveMetrics(t *testing.T) {
	srv, store, handler, superPath, _ := setupPhase2Server(t)
	ca, err := pki.EnsureCA(context.Background(), store, srv.cfg.PanelDomain, srv.cfg.PublicIP)
	if err != nil {
		t.Fatalf("EnsureCA: %v", err)
	}
	hub := agenthub.NewHub(store, ca)
	srv.SetControlPlane(ca, hub)

	nodeID, err := store.CreateNode(context.Background(), &models.Node{
		NodeUUID: "v060-metrics-node", Name: "metrics-node", Host: "198.51.100.88", Status: "online",
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	hub.ProcessHeartbeat(context.Background(), nodeID, agenthub.HeartbeatPayload{
		AgentVersion:      "v0.6.0",
		NetRxRate:         204800,
		NetTxRate:         102400,
		ActiveConnections: 7,
		TCPConnections:    42,
		UDPConnections:    19,
	})

	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	rec := doAuthedJSON(handler, http.MethodGet, superPath+"/api/dashboard/stats", cookies, csrf, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/dashboard/stats failed (%d): %s", rec.Code, rec.Body.String())
	}
	var info models.DashboardInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil {
		t.Fatalf("decode dashboard stats: %v", err)
	}
	if info.TCPConnections != 42 || info.UDPConnections != 19 {
		t.Fatalf("expected tcp=42 udp=19, got tcp=%d udp=%d", info.TCPConnections, info.UDPConnections)
	}
	if len(info.LiveMetrics) == 0 {
		t.Fatal("expected non-empty live_metrics time series")
	}
	last := info.LiveMetrics[len(info.LiveMetrics)-1]
	if last.TCPConnections != 42 || last.UDPConnections != 19 || last.RxBytes != 204800 {
		t.Fatalf("unexpected last live metric point: %+v", last)
	}
}

func TestStrictDomainLockAndDynamicPanelPath(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")

	nginxRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/settings/nginx/apply", cookies, csrf, map[string]any{
		"panel_domain":       "panel.example.com",
		"sub_domain":         "sub.example.com",
		"strict_domain_lock": true,
		"dry_run":            true,
	})
	if nginxRec.Code != http.StatusOK {
		t.Fatalf("nginx dry-run failed (%d): %s", nginxRec.Code, nginxRec.Body.String())
	}
	if !strings.Contains(nginxRec.Body.String(), "return 444;") {
		t.Fatalf("expected nginx dry-run to include return 444 catch-all: %s", nginxRec.Body.String())
	}

	badPathRec := doAuthedJSON(handler, http.MethodPatch, superPath+"/api/settings/panel-path", cookies, csrf, map[string]any{
		"panel_path": "api",
	})
	if badPathRec.Code != http.StatusBadRequest {
		t.Fatalf("expected reserved panel_path 'api' to fail with 400, got %d", badPathRec.Code)
	}

	okPathRec := doAuthedJSON(handler, http.MethodPatch, superPath+"/api/settings/panel-path", cookies, csrf, map[string]any{
		"panel_path": "/my-secret-panel",
	})
	if okPathRec.Code != http.StatusOK {
		t.Fatalf("update panel_path failed (%d): %s", okPathRec.Code, okPathRec.Body.String())
	}
	var pathResp struct {
		PanelPath string `json:"panel_path"`
	}
	_ = json.Unmarshal(okPathRec.Body.Bytes(), &pathResp)
	if pathResp.PanelPath != "/my-secret-panel" {
		t.Fatalf("expected /my-secret-panel, got %q", pathResp.PanelPath)
	}

	rawCookies := okPathRec.Result().Cookies()
	newCookies := make([]*http.Cookie, 0, len(rawCookies))
	newCSRF := csrf
	for _, c := range rawCookies {
		if c.Value == "" || c.MaxAge < 0 {
			continue
		}
		newCookies = append(newCookies, c)
		if c.Name == "mixgate_csrf" {
			newCSRF = c.Value
		}
	}

	oldMeRec := doAuthedJSON(handler, http.MethodGet, superPath+"/api/auth/me", newCookies, newCSRF, nil)
	if oldMeRec.Code != http.StatusNotFound {
		t.Fatalf("expected old panel path to return 404 after hot-swap, got %d", oldMeRec.Code)
	}
	newMeRec := doAuthedJSON(handler, http.MethodGet, "/my-secret-panel/api/auth/me", newCookies, newCSRF, nil)
	if newMeRec.Code != http.StatusOK {
		t.Fatalf("expected new panel path /my-secret-panel/api/auth/me to return 200, got %d: %s", newMeRec.Code, newMeRec.Body.String())
	}

	_ = store.SetSetting(context.Background(), "panel_domain", "panel.example.com", false)
	_ = store.SetSetting(context.Background(), "strict_domain_lock", "true", false)

	ipReq := httptest.NewRequest(http.MethodGet, "/my-secret-panel/api/auth/me", nil)
	ipReq.Host = "203.0.113.10:2053"
	for _, c := range newCookies {
		ipReq.AddCookie(c)
	}
	ipRec := httptest.NewRecorder()
	handler.ServeHTTP(ipRec, ipReq)
	if ipRec.Code != http.StatusNotFound {
		t.Fatalf("expected direct IP host to be blocked with 404 under strict_domain_lock, got %d", ipRec.Code)
	}

	domReq := httptest.NewRequest(http.MethodGet, "/my-secret-panel/api/auth/me", nil)
	domReq.Host = "panel.example.com"
	for _, c := range newCookies {
		domReq.AddCookie(c)
	}
	domRec := httptest.NewRecorder()
	handler.ServeHTTP(domRec, domReq)
	if domRec.Code != http.StatusOK {
		t.Fatalf("expected matching panel_domain host to succeed with 200, got %d", domRec.Code)
	}
}
