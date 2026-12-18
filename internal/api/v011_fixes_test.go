package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"mixgate/internal/agenthub"
	"mixgate/internal/models"
	"mixgate/internal/nodeagent/xray"
)

func TestV011RealityAutoConfigInboundManagedHostAndXrayJSON(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")

	ctx := context.Background()
	foreignID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID:        "v011-foreign-uuid",
		Name:            "de-v011-node",
		Host:            "198.51.100.88",
		NodeRole:        models.NodeRoleMix,
		AgentVersion:    "v0.1.1",
		CertFingerprint: "fp-v011-foreign",
		Status:          "online",
	})
	if err != nil {
		t.Fatalf("create foreign node: %v", err)
	}
	iranID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID:        "v011-iran-uuid",
		Name:            "ir-v011-relay",
		Host:            "185.10.20.99",
		NodeRole:        models.NodeRoleMixel,
		AgentVersion:    "v0.1.1",
		CertFingerprint: "fp-v011-iran",
		Status:          "online",
	})
	if err != nil {
		t.Fatalf("create iran node: %v", err)
	}

	applyRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/autoconfig/apply", cookies, csrf, map[string]any{
		"foreign_node_id":  foreignID,
		"iran_node_id":     iranID,
		"desired_profile":  "vless_reality",
		"reality_sni":      "www.microsoft.com",
		"auto_create_host": true,
	})
	if applyRec.Code != http.StatusCreated {
		t.Fatalf("autoconfig apply vless_reality failed (%d): %s", applyRec.Code, applyRec.Body.String())
	}

	var applyResp struct {
		Inbounds []models.Inbound     `json:"inbounds"`
		Tunnel   *models.Tunnel       `json:"tunnel"`
		Hosts    []models.InboundHost `json:"hosts"`
	}
	if err := json.Unmarshal(applyRec.Body.Bytes(), &applyResp); err != nil {
		t.Fatalf("decode autoconfig apply: %v", err)
	}
	if len(applyResp.Inbounds) != 1 {
		t.Fatalf("expected 1 vless inbound, got %d", len(applyResp.Inbounds))
	}
	vlessInb := applyResp.Inbounds[0]

	if applyResp.Tunnel == nil {
		t.Fatalf("expected auto-created iran tunnel")
	}
	if !applyResp.Tunnel.Config.CarryTCP || applyResp.Tunnel.Config.CarryUDP {
		t.Fatalf("expected VLESS tunnel carry_tcp=true carry_udp=false, got %+v", applyResp.Tunnel.Config)
	}
	if applyResp.Tunnel.Mode != "tcpmux" {
		t.Fatalf("expected VLESS tunnel mode=tcpmux, got %q", applyResp.Tunnel.Mode)
	}

	if len(applyResp.Hosts) != 1 || applyResp.Hosts[0].Security != "same" {
		t.Fatalf("expected 1 managed host with security=same, got %+v", applyResp.Hosts)
	}

	clRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/clients", cookies, csrf, map[string]any{
		"inbound_id":    vlessInb.ID,
		"email_or_name": "alice-reality",
		"max_devices":   1,
		"enabled":       true,
	})
	if clRec.Code != http.StatusCreated {
		t.Fatalf("create client failed (%d): %s", clRec.Code, clRec.Body.String())
	}
	var clResp struct {
		Client models.Client `json:"client"`
	}
	_ = json.Unmarshal(clRec.Body.Bytes(), &clResp)

	expRec := doAuthedJSON(handler, http.MethodGet, fmt.Sprintf("%s/api/clients/%d/export", superPath, clResp.Client.ID), cookies, csrf, nil)
	if expRec.Code != http.StatusOK {
		t.Fatalf("export client failed (%d): %s", expRec.Code, expRec.Body.String())
	}
	var expResp struct {
		Protocol   string                     `json:"protocol"`
		Security   string                     `json:"security"`
		Network    string                     `json:"network"`
		PrimaryURI string                     `json:"primary_uri"`
		Configs    []models.ExportedConfigItem `json:"configs"`
	}
	if err := json.Unmarshal(expRec.Body.Bytes(), &expResp); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	if expResp.Security != "reality" || expResp.Network != "tcp" {
		t.Fatalf("expected metadata security=reality network=tcp, got sec=%q net=%q", expResp.Security, expResp.Network)
	}

	parsedURI, err := url.Parse(expResp.PrimaryURI)
	if err != nil {
		t.Fatalf("parse vless uri %q: %v", expResp.PrimaryURI, err)
	}
	if parsedURI.Scheme != "vless" {
		t.Fatalf("expected vless:// scheme, got %q", parsedURI.Scheme)
	}
	if parsedURI.Hostname() != "185.10.20.99" {
		t.Fatalf("expected managed host iran IP 185.10.20.99, got %q", parsedURI.Hostname())
	}
	q := parsedURI.Query()
	for k, want := range map[string]string{
		"type":       "tcp",
		"encryption": "none",
		"security":   "reality",
		"sni":        "www.microsoft.com",
		"fp":         "chrome",
		"spx":        "/",
		"flow":       "xtls-rprx-vision",
	} {
		if got := q.Get(k); got != want {
			t.Fatalf("VLESS REALITY query %s = %q, want %q (full URI: %s)", k, got, want, expResp.PrimaryURI)
		}
	}
	if strings.TrimSpace(q.Get("pbk")) == "" {
		t.Fatalf("VLESS REALITY query pbk must be non-empty (full URI: %s)", expResp.PrimaryURI)
	}
	if strings.TrimSpace(q.Get("sid")) == "" {
		t.Fatalf("VLESS REALITY query sid must be non-empty (full URI: %s)", expResp.PrimaryURI)
	}

	cfgBytes, _, err := xray.BuildConfig([]agenthub.SyncInbound{
		{
			InboundID:  vlessInb.ID,
			Tag:        vlessInb.Tag,
			Protocol:   vlessInb.Protocol,
			Engine:     vlessInb.Engine,
			ListenPort: vlessInb.ListenPort,
			Enabled:    true,
			Settings:   json.RawMessage(vlessInb.SettingsJSON),
			Clients: []agenthub.SyncClient{
				{
					ClientID:    clResp.Client.ID,
					EmailOrName: clResp.Client.EmailOrName,
					Enabled:     true,
					Config:      json.RawMessage(clResp.Client.ConfigJSON),
				},
			},
		},
	}, 10085)
	if err != nil {
		t.Fatalf("xray.BuildConfig failed: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(cfgBytes, &doc); err != nil {
		t.Fatalf("invalid xray json: %v", err)
	}
	inbs := doc["inbounds"].([]any)
	inbObj := inbs[1].(map[string]any)
	st := inbObj["settings"].(map[string]any)
	if st["decryption"] != "none" {
		t.Fatalf("expected settings.decryption=none, got %v", st["decryption"])
	}
	clients := st["clients"].([]any)
	cl0 := clients[0].(map[string]any)
	if cl0["flow"] != "xtls-rprx-vision" {
		t.Fatalf("expected client flow=xtls-rprx-vision, got %v", cl0["flow"])
	}
	streamObj := inbObj["streamSettings"].(map[string]any)
	if streamObj["network"] != "tcp" || streamObj["security"] != "reality" {
		t.Fatalf("expected streamSettings network=tcp security=reality, got %+v", streamObj)
	}
	relObj := streamObj["realitySettings"].(map[string]any)
	if relObj["dest"] != "www.microsoft.com:443" || strings.TrimSpace(fmt.Sprint(relObj["privateKey"])) == "" {
		t.Fatalf("invalid realitySettings in xray config: %+v", relObj)
	}
}
