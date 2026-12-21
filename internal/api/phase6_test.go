package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mixgate/internal/config"
	"mixgate/internal/events"
	"mixgate/internal/models"
	"mixgate/internal/publicapi"
	"mixgate/internal/subserver"
)

func doPublicAPI(handler http.Handler, method, path, headerName, headerVal string, payload any) *httptest.ResponseRecorder {
	var body []byte
	if payload != nil {
		body, _ = json.Marshal(payload)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if headerName != "" {
		req.Header.Set(headerName, headerVal)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestPhase6SubServerNegotiationThemesDownloadsAndFallback(t *testing.T) {
	ctx := context.Background()
	srv, store, panelHandler, superPath, _ := setupPhase2Server(t)
	superCookies, superCSRF := loginSession(t, panelHandler, superPath, "super", "SuperPass123!")

	if got := subserver.ResolveSubHost("sub.mix.example", "panel.mix.example", "203.0.113.9"); got != "sub.mix.example" {
		t.Fatalf("expected sub domain first, got %q", got)
	}
	if got := subserver.ResolveSubHost("", "panel.mix.example", "203.0.113.9"); got != "panel.mix.example" {
		t.Fatalf("expected panel domain fallback, got %q", got)
	}
	if got := subserver.ResolveSubHost("", "", "203.0.113.9"); got != "203.0.113.9" {
		t.Fatalf("expected public IP fallback, got %q", got)
	}
	if got := subserver.ResolveSubURL("", "panel.mix.example", "203.0.113.9", 2096, true); got != "https://panel.mix.example:2096" {
		t.Fatalf("unexpected TLS fallback URL: %q", got)
	}

	nodeID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID: "p6-sub-node",
		Name:     "amsterdam-1",
		Host:     "198.51.100.77",
		NodeRole: models.NodeRoleMix,
		Status:   "online",
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	wgInbRec := doAuthedJSON(panelHandler, http.MethodPost, superPath+"/api/inbounds", superCookies, superCSRF, map[string]any{
		"node_id":     nodeID,
		"tag":         "wg-nl",
		"protocol":    "wireguard",
		"listen_port": 51820,
		"settings":    map[string]any{"address_cidr": "10.77.0.1/24"},
		"enabled":     true,
	})
	if wgInbRec.Code != http.StatusCreated {
		t.Fatalf("create wg inbound: %d %s", wgInbRec.Code, wgInbRec.Body.String())
	}
	var wgInbResp struct {
		Inbound models.Inbound `json:"inbound"`
	}
	_ = json.Unmarshal(wgInbRec.Body.Bytes(), &wgInbResp)

	expTime := time.Date(2027, 6, 1, 12, 0, 0, 0, time.UTC)
	wgClientRec := doAuthedJSON(panelHandler, http.MethodPost, superPath+"/api/clients", superCookies, superCSRF, map[string]any{
		"inbound_id":          wgInbResp.Inbound.ID,
		"email_or_name":       "sub-vip-user",
		"traffic_limit_bytes": int64(50 * 1024 * 1024 * 1024),
		"expiry_time":         expTime.Format(time.RFC3339),
		"max_devices":         2,
		"enabled":             true,
	})
	if wgClientRec.Code != http.StatusCreated {
		t.Fatalf("create wg client: %d %s", wgClientRec.Code, wgClientRec.Body.String())
	}
	var wgClientResp struct {
		Client models.Client `json:"client"`
	}
	_ = json.Unmarshal(wgClientRec.Body.Bytes(), &wgClientResp)
	client := wgClientResp.Client

	_, _, _ = store.ApplyClientTelemetry(ctx, client.ID, 2*1024*1024*1024, 1*1024*1024*1024, true, nil)

	panelID, err := store.CreateNodePanel(ctx, &models.NodePanel{
		Name:            "de-3xui-panel",
		PanelType:       models.PanelType3xUI,
		BaseURL:         "https://de3x.example.com:2053",
		AuthMode:        models.PanelAuthBearer,
		TLSMode:         models.TLSModeSkip,
		PermissionLevel: models.PermClientManagement,
		APIGeneration:   models.APIGenAuto,
		Status:          models.PanelStatusOnline,
		Enabled:         true,
	})
	if err != nil {
		t.Fatalf("create node panel: %v", err)
	}
	_, err = store.CreateRemoteClientBinding(ctx, &models.RemoteClientBinding{
		ClientID:        client.ID,
		NodePanelID:     panelID,
		RemoteInboundID: "1",
		RemoteClientID:  "uuid-remote-1",
		RemoteEmail:     "sub-vip-user",
		ShareLinks:      []string{"vless://11111111-2222-3333-4444-555555555555@de.example.com:443?security=tls&type=ws#DE-Remote"},
		Enabled:         true,
	})
	if err != nil {
		t.Fatalf("create remote binding: %v", err)
	}

	ovpnInbRec := doAuthedJSON(panelHandler, http.MethodPost, superPath+"/api/inbounds", superCookies, superCSRF, map[string]any{
		"node_id":     nodeID,
		"tag":         "ovpn-nl",
		"protocol":    "openvpn",
		"listen_port": 1194,
		"settings":    map[string]any{"transport": "udp", "cipher": "AES-256-GCM", "auth_digest": "SHA256"},
		"enabled":     true,
	})
	if ovpnInbRec.Code != http.StatusCreated {
		t.Fatalf("create ovpn inbound: %d %s", ovpnInbRec.Code, ovpnInbRec.Body.String())
	}
	var ovpnInbResp struct {
		Inbound models.Inbound `json:"inbound"`
	}
	_ = json.Unmarshal(ovpnInbRec.Body.Bytes(), &ovpnInbResp)
	ovpnClientRec := doAuthedJSON(panelHandler, http.MethodPost, superPath+"/api/clients", superCookies, superCSRF, map[string]any{
		"inbound_id":    ovpnInbResp.Inbound.ID,
		"email_or_name": "ovpn-user",
		"enabled":       true,
	})
	var ovpnClientResp struct {
		Client models.Client `json:"client"`
	}
	_ = json.Unmarshal(ovpnClientRec.Body.Bytes(), &ovpnClientResp)

	_ = store.SetSetting(ctx, "panel_domain", "panel.mixgate.example", false)
	_ = store.SetSetting(ctx, "sub_brand_title", "MixGate Cloud", false)
	_ = store.SetSetting(ctx, "sub_support_url", "https://t.me/mixgate_support", false)
	_ = store.SetSetting(ctx, "sub_announcement", "All relays operational", false)

	subSrv := subserver.New(subserver.Options{
		Host:     "127.0.0.1",
		Port:     2096,
		Store:    store,
		Config:   &config.Config{SubPort: 2096, PublicIP: "203.0.113.10"},
		Exporter: srv,
	})
	subHandler := subSrv.Handler()

	for _, badPath := range []string{"/", "/sub/nonexistent_token_123", "/mg-secret"} {
		req := httptest.NewRequest(http.MethodGet, badPath, nil)
		rec := httptest.NewRecorder()
		subHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("subserver %s expected 404, got %d", badPath, rec.Code)
		}
		if strings.Contains(rec.Body.String(), superPath) {
			t.Fatalf("subserver leaked admin path on %s", badPath)
		}
	}

	vpnReq := httptest.NewRequest(http.MethodGet, "/sub/"+client.SubToken, nil)
	vpnReq.Header.Set("User-Agent", "v2rayNG/1.8.32")
	vpnReq.Header.Set("Accept", "*/*")
	vpnRec := httptest.NewRecorder()
	subHandler.ServeHTTP(vpnRec, vpnReq)
	if vpnRec.Code != http.StatusOK {
		t.Fatalf("vpn app sub expected 200, got %d", vpnRec.Code)
	}

	wantUserInfo := fmt.Sprintf("upload=0; download=%d; total=%d; expire=%d",
		int64(3*1024*1024*1024), int64(50*1024*1024*1024), expTime.Unix())
	if got := vpnRec.Header().Get("Subscription-Userinfo"); got != wantUserInfo {
		t.Fatalf("Subscription-Userinfo mismatch:\ngot:  %q\nwant: %q", got, wantUserInfo)
	}
	if vpnRec.Header().Get("Profile-Update-Interval") != "12" {
		t.Fatalf("expected Profile-Update-Interval 12")
	}
	if vpnRec.Header().Get("Support-Url") != "https://t.me/mixgate_support" {
		t.Fatalf("unexpected Support-Url: %q", vpnRec.Header().Get("Support-Url"))
	}
	decodedSub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(vpnRec.Body.String()))
	if err != nil {
		t.Fatalf("expected valid base64 subscription payload: %v", err)
	}
	subText := string(decodedSub)
	if !strings.Contains(subText, "wireguard://") || !strings.Contains(subText, "vless://11111111-2222-3333-4444-555555555555@de.example.com:443") {
		t.Fatalf("expected unified local wireguard + remote 3x-ui vless URIs, got:\n%s", subText)
	}

	for _, theme := range []string{subserver.ThemeCarbonDark, subserver.ThemeEmeraldGlass, subserver.ThemeMinimalLight} {
		_ = store.SetSetting(ctx, "sub_theme", theme, false)
		htmlReq := httptest.NewRequest(http.MethodGet, "/sub/"+client.SubToken, nil)
		htmlReq.Header.Set("Accept", "text/html,application/xhtml+xml")
		htmlReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
		htmlRec := httptest.NewRecorder()
		subHandler.ServeHTTP(htmlRec, htmlReq)
		if htmlRec.Code != http.StatusOK {
			t.Fatalf("browser sub page (%s) expected 200, got %d", theme, htmlRec.Code)
		}
		if !strings.Contains(htmlRec.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("expected text/html content type")
		}
		htmlBody := htmlRec.Body.String()
		for _, fragment := range []string{
			`data-theme="` + theme + `"`,
			"MixGate Cloud",
			"All relays operational",
			"http://panel.mixgate.example:2096/sub/" + client.SubToken,
			"hiddify://import/",
			"v2rayng://install-config?",
			"streisand://import/",
			"<svg",
			"Android", "iOS", "Windows", "macOS", "Linux",
		} {
			if !strings.Contains(htmlBody, fragment) {
				t.Fatalf("theme %s HTML page missing %q", theme, fragment)
			}
		}
	}

	wgDlReq := httptest.NewRequest(http.MethodGet, "/sub/"+client.SubToken+"/wg/0.conf", nil)
	wgDlRec := httptest.NewRecorder()
	subHandler.ServeHTTP(wgDlRec, wgDlReq)
	if wgDlRec.Code != http.StatusOK {
		t.Fatalf("wg .conf download expected 200, got %d", wgDlRec.Code)
	}
	if !strings.Contains(wgDlRec.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("expected Content-Disposition attachment on wg download")
	}
	if !strings.Contains(wgDlRec.Body.String(), "[Interface]") || !strings.Contains(wgDlRec.Body.String(), "[Peer]") {
		t.Fatalf("invalid WireGuard .conf body")
	}

	ovpnDlReq := httptest.NewRequest(http.MethodGet, "/sub/"+ovpnClientResp.Client.SubToken+"/ovpn", nil)
	ovpnDlRec := httptest.NewRecorder()
	subHandler.ServeHTTP(ovpnDlRec, ovpnDlReq)
	if ovpnDlRec.Code != http.StatusOK || !strings.Contains(ovpnDlRec.Body.String(), "remote 198.51.100.77 1194") {
		t.Fatalf("ovpn download failed: %d %s", ovpnDlRec.Code, ovpnDlRec.Body.String())
	}

	jsonReq := httptest.NewRequest(http.MethodGet, "/sub/"+client.SubToken+"/json", nil)
	jsonRec := httptest.NewRecorder()
	subHandler.ServeHTTP(jsonRec, jsonReq)
	if jsonRec.Code != http.StatusOK {
		t.Fatalf("sub json endpoint expected 200, got %d", jsonRec.Code)
	}
}

func TestPhase6PublicBotAPIScopesResellerQuotasRateLimitAndOpenAPI(t *testing.T) {
	ctx := context.Background()
	_, store, handler, superPath, _ := setupPhase2Server(t)
	superCookies, superCSRF := loginSession(t, handler, superPath, "super", "SuperPass123!")

	for _, specPath := range []string{"/api/openapi.json", superPath + "/api/openapi.json"} {
		rec := doPublicAPI(handler, http.MethodGet, specPath, "", "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", specPath, rec.Code)
		}
		var doc map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatalf("invalid openapi json at %s: %v", specPath, err)
		}
		if doc["openapi"] != "3.1.0" {
			t.Fatalf("expected openapi 3.1.0, got %v", doc["openapi"])
		}
		paths, _ := doc["paths"].(map[string]any)
		for _, mustPath := range []string{
			"/api/v1/info",
			"/api/v1/nodes",
			"/api/v1/inbounds",
			"/api/v1/clients",
			"/api/v1/clients/{id}",
			"/api/v1/clients/by-name/{name}",
			"/api/v1/clients/{id}/reset-traffic",
			"/api/v1/clients/{id}/toggle",
			"/api/v1/clients/{id}/export",
			"/api/v1/tunnels",
			"/api/v1/admins",
			"/api/v1/admins/{id}",
		} {
			if _, ok := paths[mustPath]; !ok {
				t.Fatalf("openapi spec missing path %s", mustPath)
			}
		}
		if _, hasWebhooks := doc["webhooks"].(map[string]any); !hasWebhooks {
			t.Fatalf("openapi spec missing webhooks map")
		}
	}

	nodeID, _ := store.CreateNode(ctx, &models.Node{
		NodeUUID: "p6-api-node",
		Name:     "paris-1",
		Host:     "198.51.100.88",
		NodeRole: models.NodeRoleMix,
		Status:   "online",
	})
	inbRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", superCookies, superCSRF, map[string]any{
		"node_id":     nodeID,
		"tag":         "vless-paris",
		"protocol":    "vless",
		"listen_port": 8443,
		"settings": map[string]any{
			"decryption": "none",
			"stream":     map[string]any{"network": "ws", "security": "none", "ws": map[string]any{"path": "/ws"}},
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

	superAdmin, _ := store.GetAdminByUsername(ctx, "super")
	resellerAdmin, _ := store.GetAdminByUsername(ctx, "reseller")

	issueKey := func(name string, adminID int64, scopes []string, rpm int) string {
		rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/api-keys", superCookies, superCSRF, map[string]any{
			"name":           name,
			"admin_id":       adminID,
			"scopes":         scopes,
			"rate_limit_rpm": rpm,
			"enabled":        true,
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("issue api key %s failed (%d): %s", name, rec.Code, rec.Body.String())
		}
		var out struct {
			RawKey string `json:"raw_key"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if !strings.HasPrefix(out.RawKey, "mgapi_") {
			t.Fatalf("expected mgapi_ prefix, got %q", out.RawKey)
		}
		return out.RawKey
	}

	superFullKey := issueKey("super-bot", superAdmin.ID, publicapi.AllScopes, 500)
	readOnlyKey := issueKey("readonly-bot", superAdmin.ID, []string{publicapi.ScopeInfoRead, publicapi.ScopeClientsRead}, 500)
	resellerKey := issueKey("reseller-bot", resellerAdmin.ID, []string{publicapi.ScopeInfoRead, publicapi.ScopeClientsRead, publicapi.ScopeClientsWrite}, 500)
	tightRPMKey := issueKey("rpm-2", superAdmin.ID, []string{publicapi.ScopeInfoRead}, 2)

	if rec := doPublicAPI(handler, http.MethodGet, "/api/v1/info", "", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing key expected 401, got %d", rec.Code)
	}
	if rec := doPublicAPI(handler, http.MethodGet, "/api/v1/info", "X-API-Key", superFullKey, nil); rec.Code != http.StatusOK {
		t.Fatalf("X-API-Key auth expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doPublicAPI(handler, http.MethodGet, "/api/v1/info", "Authorization", "Bearer "+readOnlyKey, nil); rec.Code != http.StatusOK {
		t.Fatalf("Bearer auth expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	forbidCreate := doPublicAPI(handler, http.MethodPost, "/api/v1/clients", "X-API-Key", readOnlyKey, map[string]any{
		"inbound_id": inbResp.Inbound.ID,
		"name":       "should-fail",
	})
	if forbidCreate.Code != http.StatusForbidden {
		t.Fatalf("missing clients:write scope expected 403, got %d", forbidCreate.Code)
	}

	superClientRec := doPublicAPI(handler, http.MethodPost, "/api/v1/clients", "X-API-Key", superFullKey, map[string]any{
		"inbound_id":          inbResp.Inbound.ID,
		"name":                "super-owned-client",
		"traffic_limit_bytes": 10737418240,
		"on_hold":             true,
		"on_hold_duration_sec": 2592000,
	})
	if superClientRec.Code != http.StatusCreated {
		t.Fatalf("super create client failed: %d %s", superClientRec.Code, superClientRec.Body.String())
	}
	var superCreated struct {
		Client struct {
			ID     int64  `json:"id"`
			SubURL string `json:"sub_url"`
		} `json:"client"`
	}
	_ = json.Unmarshal(superClientRec.Body.Bytes(), &superCreated)
	if !strings.Contains(superCreated.Client.SubURL, "/sub/") {
		t.Fatalf("expected sub_url in client response, got %q", superCreated.Client.SubURL)
	}

	resListBefore := doPublicAPI(handler, http.MethodGet, "/api/v1/clients", "X-API-Key", resellerKey, nil)
	if resListBefore.Code != http.StatusOK {
		t.Fatalf("reseller list clients failed: %d", resListBefore.Code)
	}
	var resListStruct struct {
		Total int `json:"total"`
	}
	_ = json.Unmarshal(resListBefore.Body.Bytes(), &resListStruct)
	if resListStruct.Total != 0 {
		t.Fatalf("reseller key must not see super-admin clients, got total=%d", resListStruct.Total)
	}
	if rec := doPublicAPI(handler, http.MethodGet, fmt.Sprintf("/api/v1/clients/%d", superCreated.Client.ID), "X-API-Key", resellerKey, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("reseller fetching super client expected 404 isolation, got %d", rec.Code)
	}

	resCreate1 := doPublicAPI(handler, http.MethodPost, "/api/v1/clients", "X-API-Key", resellerKey, map[string]any{
		"inbound_id": inbResp.Inbound.ID,
		"name":       "reseller-c1",
	})
	if resCreate1.Code != http.StatusCreated {
		t.Fatalf("reseller first client expected 201 (max_clients=1), got %d: %s", resCreate1.Code, resCreate1.Body.String())
	}
	resCreate2 := doPublicAPI(handler, http.MethodPost, "/api/v1/clients", "X-API-Key", resellerKey, map[string]any{
		"inbound_id": inbResp.Inbound.ID,
		"name":       "reseller-c2-over-quota",
	})
	if resCreate2.Code != http.StatusForbidden {
		t.Fatalf("reseller exceeding max_clients=1 expected 403, got %d: %s", resCreate2.Code, resCreate2.Body.String())
	}

	byNameRec := doPublicAPI(handler, http.MethodGet, "/api/v1/clients/by-name/reseller-c1", "X-API-Key", resellerKey, nil)
	if byNameRec.Code != http.StatusOK {
		t.Fatalf("get client by name expected 200, got %d", byNameRec.Code)
	}
	expRec := doPublicAPI(handler, http.MethodGet, fmt.Sprintf("/api/v1/clients/%d/export", superCreated.Client.ID), "X-API-Key", superFullKey, nil)
	if expRec.Code != http.StatusOK || !strings.Contains(expRec.Body.String(), "vless://") {
		t.Fatalf("public export client failed: %d %s", expRec.Code, expRec.Body.String())
	}

	for i := 0; i < 2; i++ {
		rec := doPublicAPI(handler, http.MethodGet, "/api/v1/info", "X-API-Key", tightRPMKey, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("rpm request %d expected 200, got %d", i+1, rec.Code)
		}
	}
	rateLimitedRec := doPublicAPI(handler, http.MethodGet, "/api/v1/info", "X-API-Key", tightRPMKey, nil)
	if rateLimitedRec.Code != http.StatusTooManyRequests {
		t.Fatalf("3rd immediate request on RPM=2 key expected 429, got %d", rateLimitedRec.Code)
	}
	if rateLimitedRec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429")
	}
}

func TestPhase6WebhookHMACSigningRetryAndDeliveryLog(t *testing.T) {
	srv, store, handler, superPath, _ := setupPhase2Server(t)
	srv.SetAllowLoopbackForTest(true)
	superCookies, superCSRF := loginSession(t, handler, superPath, "super", "SuperPass123!")

	disp := srv.EnableWebhooks(1)
	disp.SetRetryPolicy(3, 10*time.Millisecond)
	t.Cleanup(disp.Stop)

	var attempts atomic.Int32
	doneCh := make(chan struct{}, 1)
	var gotSig, gotEvent string
	var gotBody []byte

	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		body, _ := io.ReadAll(r.Body)
		if n == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		gotSig = r.Header.Get("X-MixGate-Signature")
		gotEvent = r.Header.Get("X-MixGate-Event")
		gotBody = body
		w.WriteHeader(http.StatusOK)
		select {
		case doneCh <- struct{}{}:
		default:
		}
	}))
	defer receiver.Close()

	secret := "whsec_unit_test_hmac_secret_2026"
	whRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/webhooks", superCookies, superCSRF, map[string]any{
		"name":    "billing-hook",
		"url":     receiver.URL,
		"secret":  secret,
		"events":  []string{events.ClientCreated, events.SecurityBan},
		"enabled": true,
	})
	if whRec.Code != http.StatusCreated {
		t.Fatalf("create webhook failed: %d %s", whRec.Code, whRec.Body.String())
	}

	srv.EventBus().Publish(events.Event{
		Type:    events.SecurityBan,
		Key:     "ip-198.51.100.99",
		Title:   "Brute-force IP banned",
		Message: "IP 198.51.100.99 banned",
		Data:    map[string]any{"ip": "198.51.100.99"},
	})

	select {
	case <-doneCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for webhook delivery")
	}

	if attempts.Load() != 2 {
		t.Fatalf("expected 2 attempts (1 retry after 500), got %d", attempts.Load())
	}
	if gotEvent != events.SecurityBan {
		t.Fatalf("expected X-MixGate-Event %q, got %q", events.SecurityBan, gotEvent)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(gotBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != wantSig {
		t.Fatalf("HMAC signature mismatch:\ngot:  %s\nwant: %s", gotSig, wantSig)
	}

	disp.Stop()
	hooks, err := store.ListWebhooks(context.Background())
	if err != nil || len(hooks) != 1 || hooks[0].LastStatusCode != http.StatusOK {
		t.Fatalf("expected webhook last_status_code=200, got %+v (err=%v)", hooks, err)
	}
	logs, err := store.ListNotificationLogs(context.Background(), models.NotifyChannelWebhook, 10)
	if err != nil || len(logs) == 0 || logs[0].Status != models.NotifyStatusSent {
		t.Fatalf("expected sent webhook notification log, got %+v (err=%v)", logs, err)
	}
}
