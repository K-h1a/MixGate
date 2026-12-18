package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mixgate/internal/auth"
	"mixgate/internal/models"
	"mixgate/internal/subserver"
	"mixgate/internal/version"
)

func TestV020MultiInboundClientsGroupsBulkSmartSearchAndRestart(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()

	var restartCalled atomic.Int32
	env.server.SetRestartFunc(func() {
		restartCalled.Add(1)
	})

	cookies, csrf := loginAs(t, env.handler, env.superPath, env.superUser, env.superPass)

	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, env.superPath+path, rdr)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(auth.CSRFHeaderName, csrf)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		return rec
	}

	nodeID, err := env.store.CreateNode(ctx, &models.Node{
		NodeUUID:        "uuid-v020-node",
		Name:            "nl-amsterdam",
		Host:            "203.0.113.55",
		NodeRole:        models.NodeRoleMix,
		CertFingerprint: "fp-v020",
		Status:          "online",
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	wgInbID, err := env.store.CreateInbound(ctx, &models.Inbound{
		NodeID:       nodeID,
		Tag:          "wg-main",
		Protocol:     "wireguard",
		Engine:       "kernel_wg",
		ListenPort:   51820,
		SettingsJSON: `{"interface_name":"wg0","address_cidr":"10.88.0.1/24","public_key":"serverWGPub","mtu":1420}`,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create wg inbound: %v", err)
	}
	vlessInbID, err := env.store.CreateInbound(ctx, &models.Inbound{
		NodeID:       nodeID,
		Tag:          "vless-reality",
		Protocol:     "vless",
		Engine:       "xray",
		ListenPort:   443,
		SettingsJSON: `{"decryption":"none","flow":"xtls-rprx-vision","stream":{"network":"raw","security":"reality","reality":{"dest":"www.microsoft.com:443","serverNames":["www.microsoft.com"],"publicKey":"pbkTest123","shortIds":["1234"]}}}`,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create vless inbound: %v", err)
	}
	trojanInbID, err := env.store.CreateInbound(ctx, &models.Inbound{
		NodeID:       nodeID,
		Tag:          "trojan-tls",
		Protocol:     "trojan",
		Engine:       "xray",
		ListenPort:   8443,
		SettingsJSON: `{"stream":{"network":"ws","security":"tls","ws":{"path":"/tr"},"tls":{"serverName":"tr.example.com"}}}`,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create trojan inbound: %v", err)
	}

	grpRec := doJSON(http.MethodPost, "/api/client-groups", map[string]any{
		"name":                "VIP",
		"color":               "#10b981",
		"description":         "High priority users",
		"default_inbound_ids": []int64{wgInbID, vlessInbID},
	})
	if grpRec.Code != http.StatusCreated {
		t.Fatalf("create group failed (%d): %s", grpRec.Code, grpRec.Body.String())
	}
	var grpResp struct {
		Group models.ClientGroup `json:"group"`
	}
	_ = json.Unmarshal(grpRec.Body.Bytes(), &grpResp)
	if grpResp.Group.ID <= 0 || len(grpResp.Group.DefaultInboundIDs) != 2 {
		t.Fatalf("unexpected group response: %+v", grpResp.Group)
	}

	expTime := time.Now().UTC().Add(10 * 24 * time.Hour).Truncate(time.Second)
	createRec := doJSON(http.MethodPost, "/api/clients", map[string]any{
		"inbound_ids":         []int64{wgInbID, vlessInbID, trojanInbID},
		"group_id":            grpResp.Group.ID,
		"note":                "golden-vip-account",
		"email_or_name":       "multi-user-1",
		"traffic_limit_bytes": int64(5000),
		"expiry_time":         expTime.Format(time.RFC3339),
		"max_devices":         1,
		"enabled":             true,
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create multi-inbound client failed (%d): %s", createRec.Code, createRec.Body.String())
	}
	var clResp struct {
		Client models.Client `json:"client"`
	}
	_ = json.Unmarshal(createRec.Body.Bytes(), &clResp)
	client := clResp.Client
	if len(client.AttachedInbounds) != 3 {
		t.Fatalf("expected 3 attached inbounds, got %d", len(client.AttachedInbounds))
	}
	if client.GroupName != "VIP" || client.Note != "golden-vip-account" {
		t.Fatalf("unexpected group/note: %+v", client)
	}

	var vlessUUID string
	for _, ai := range client.AttachedInbounds {
		if ai.InboundID == vlessInbID {
			vlessUUID = ai.UUID
		}
	}
	if vlessUUID == "" {
		t.Fatalf("expected VLESS UUID to be populated in client_inbounds")
	}

	expRec := doJSON(http.MethodGet, fmt.Sprintf("/api/clients/%d/export", client.ID), nil)
	if expRec.Code != http.StatusOK {
		t.Fatalf("export multi-inbound client failed (%d): %s", expRec.Code, expRec.Body.String())
	}
	var expResp struct {
		Configs []models.ExportedConfigItem `json:"configs"`
	}
	_ = json.Unmarshal(expRec.Body.Bytes(), &expResp)
	if len(expResp.Configs) != 3 {
		t.Fatalf("expected 3 exported configs (WG + VLESS + Trojan), got %d", len(expResp.Configs))
	}

	subSrv := subserver.New(subserver.Options{
		Host:     "127.0.0.1",
		Port:     2096,
		Store:    env.store,
		Config:   env.cfg,
		Exporter: env.server,
	})
	subReq := httptest.NewRequest(http.MethodGet, "/sub/"+client.SubToken+"?format=raw", nil)
	subReq.Header.Set("User-Agent", "v2rayNG/1.8.5")
	subRec := httptest.NewRecorder()
	subSrv.Handler().ServeHTTP(subRec, subReq)
	if subRec.Code != http.StatusOK {
		t.Fatalf("sub link failed (%d): %s", subRec.Code, subRec.Body.String())
	}
	subBody := subRec.Body.String()
	if !strings.Contains(subBody, "wireguard://") || !strings.Contains(subBody, "vless://") || !strings.Contains(subBody, "trojan://") {
		t.Fatalf("unified sub link must include wireguard://, vless://, and trojan://, got:\n%s", subBody)
	}

	fullSubURL := fmt.Sprintf("http://1.2.3.4:52238/sub/%s?format=html", client.SubToken)
	for _, q := range []string{fullSubURL, "/sub/" + client.SubToken, vlessUUID, "golden-vip"} {
		sRec := doJSON(http.MethodGet, "/api/clients?q="+q, nil)
		if sRec.Code != http.StatusOK {
			t.Fatalf("smart search %q failed: %d", q, sRec.Code)
		}
		var listResp struct {
			Clients []models.Client `json:"clients"`
		}
		_ = json.Unmarshal(sRec.Body.Bytes(), &listResp)
		if len(listResp.Clients) != 1 || listResp.Clients[0].ID != client.ID {
			t.Fatalf("smart search %q expected client %d, got %d results", q, client.ID, len(listResp.Clients))
		}
	}

	_, autoDis1, _, _, err := env.store.ApplyClientInboundTelemetryDetailed(ctx, client.ID, wgInbID, 1200, 800, true, nil)
	if err != nil || autoDis1 {
		t.Fatalf("wg telemetry failed: err=%v autoDis=%v", err, autoDis1)
	}
	_, autoDis2, _, _, err := env.store.ApplyClientInboundTelemetryDetailed(ctx, client.ID, vlessInbID, 1000, 500, true, nil)
	if err != nil || autoDis2 {
		t.Fatalf("vless telemetry failed: err=%v autoDis=%v", err, autoDis2)
	}
	_, autoDis3, reason3, _, err := env.store.ApplyClientInboundTelemetryDetailed(ctx, client.ID, trojanInbID, 1000, 600, true, nil)
	if err != nil || !autoDis3 || reason3 != "quota_reached" {
		t.Fatalf("expected trojan telemetry to push unified traffic over 5000 limit and auto-disable, got err=%v autoDis=%v reason=%q", err, autoDis3, reason3)
	}
	reloaded, _ := env.store.GetClientByID(ctx, client.ID)
	if reloaded.TrafficUsedBytes != 5100 || reloaded.Enabled {
		t.Fatalf("expected unified traffic=5100 and enabled=false, got used=%d enabled=%v", reloaded.TrafficUsedBytes, reloaded.Enabled)
	}

	unlimRec := doJSON(http.MethodPost, "/api/clients", map[string]any{
		"inbound_ids":   []int64{vlessInbID},
		"email_or_name": "unlimited-user",
		"enabled":       true,
	})
	if unlimRec.Code != http.StatusCreated {
		t.Fatalf("create unlimited user failed: %s", unlimRec.Body.String())
	}
	var unlimResp struct {
		Client models.Client `json:"client"`
	}
	_ = json.Unmarshal(unlimRec.Body.Bytes(), &unlimResp)

	bulkExpRec := doJSON(http.MethodPost, "/api/clients/bulk", map[string]any{
		"action":     "adjust_expiry",
		"client_ids": []int64{client.ID, unlimResp.Client.ID},
		"days":       5,
	})
	if bulkExpRec.Code != http.StatusOK {
		t.Fatalf("bulk adjust_expiry failed (%d): %s", bulkExpRec.Code, bulkExpRec.Body.String())
	}
	var bulkRes struct {
		Affected int `json:"affected"`
		Skipped  int `json:"skipped"`
	}
	_ = json.Unmarshal(bulkExpRec.Body.Bytes(), &bulkRes)
	if bulkRes.Affected != 1 || bulkRes.Skipped != 1 {
		t.Fatalf("expected adjust_expiry affected=1 skipped=1 (unlimited), got %+v", bulkRes)
	}

	bulkAttachRec := doJSON(http.MethodPost, "/api/clients/bulk", map[string]any{
		"action":      "attach_inbounds",
		"client_ids":  []int64{unlimResp.Client.ID},
		"inbound_ids": []int64{trojanInbID},
	})
	if bulkAttachRec.Code != http.StatusOK {
		t.Fatalf("bulk attach_inbounds failed: %s", bulkAttachRec.Body.String())
	}
	unlimAfter, _ := env.store.GetClientByID(ctx, unlimResp.Client.ID)
	if len(unlimAfter.AttachedInbounds) != 2 {
		t.Fatalf("expected 2 attached inbounds after bulk attach, got %d", len(unlimAfter.AttachedInbounds))
	}

	dashRec := doJSON(http.MethodGet, "/api/dashboard/info", nil)
	if dashRec.Code != http.StatusOK {
		t.Fatalf("dashboard info failed: %d", dashRec.Code)
	}
	var dash models.DashboardInfo
	_ = json.Unmarshal(dashRec.Body.Bytes(), &dash)
	if dash.MasterVersion != version.Version || dash.PanelUptimeSec < 1 {
		t.Fatalf("unexpected dashboard version/uptime: ver=%q uptime=%d", dash.MasterVersion, dash.PanelUptimeSec)
	}

	restartRec := doJSON(http.MethodPost, "/api/settings/restart-panel", nil)
	if restartRec.Code != http.StatusOK {
		t.Fatalf("restart-panel failed (%d): %s", restartRec.Code, restartRec.Body.String())
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if restartCalled.Load() > 0 {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("expected restart callback to fire")
}
