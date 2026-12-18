package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"mixgate/internal/models"
)

func TestManagedHostsCRUDAndMultiHostExports(t *testing.T) {
	_, store, handler, superPath, resPath := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	resCookies, resCSRF := loginSession(t, handler, resPath, "reseller", "ResellerPass123!")

	resHostRec := doAuthedJSON(handler, http.MethodGet, resPath+"/api/hosts", resCookies, resCSRF, nil)
	if resHostRec.Code != http.StatusForbidden {
		t.Fatalf("expected reseller without hosts permission to get 403, got %d", resHostRec.Code)
	}

	nodeID, err := store.CreateNode(context.Background(), &models.Node{
		NodeUUID:        "node-phase27-uuid",
		Name:            "de-fra-01",
		Host:            "198.51.100.10",
		AgentVersion:    "0.2.7",
		CertFingerprint: "fp-test-27",
		Status:          "online",
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	vlessRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", cookies, csrf, map[string]any{
		"node_id":     nodeID,
		"tag":         "vless-ws-main",
		"protocol":    "vless",
		"listen_port": 443,
		"enabled":     true,
		"settings": map[string]any{
			"decryption": "none",
			"stream": map[string]any{
				"network":  "ws",
				"security": "tls",
				"ws": map[string]any{
					"path": "/default-ws",
					"host": "origin.example.com",
				},
				"tls": map[string]any{
					"server_name": "origin.example.com",
					"fingerprint": "chrome",
				},
			},
		},
	})
	if vlessRec.Code != http.StatusCreated {
		t.Fatalf("create vless inbound failed: %d %s", vlessRec.Code, vlessRec.Body.String())
	}
	var vlessResp struct {
		Inbound models.Inbound `json:"inbound"`
	}
	_ = json.Unmarshal(vlessRec.Body.Bytes(), &vlessResp)
	vlessInbID := vlessResp.Inbound.ID

	clRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/clients", cookies, csrf, map[string]any{
		"inbound_id":    vlessInbID,
		"email_or_name": "alice",
		"max_devices":   1,
		"enabled":       true,
	})
	if clRec.Code != http.StatusCreated {
		t.Fatalf("create vless client failed: %d %s", clRec.Code, clRec.Body.String())
	}
	var clResp struct {
		Client models.Client `json:"client"`
	}
	_ = json.Unmarshal(clRec.Body.Bytes(), &clResp)
	vlessClientID := clResp.Client.ID

	fallbackExp := doAuthedJSON(handler, http.MethodGet, fmt.Sprintf("%s/api/clients/%d/export", superPath, vlessClientID), cookies, csrf, nil)
	if fallbackExp.Code != http.StatusOK {
		t.Fatalf("fallback export failed: %d %s", fallbackExp.Code, fallbackExp.Body.String())
	}
	var fallbackData struct {
		Configs []exportedConfigItem `json:"configs"`
	}
	_ = json.Unmarshal(fallbackExp.Body.Bytes(), &fallbackData)
	if len(fallbackData.Configs) != 1 || !strings.Contains(fallbackData.Configs[0].ShareURI, "@198.51.100.10:443?") {
		t.Fatalf("expected fallback to node host 198.51.100.10:443, got %+v", fallbackData.Configs)
	}

	h1Rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/hosts", cookies, csrf, map[string]any{
		"inbound_id":         vlessInbID,
		"remark":             "{email} - {tag} ({node}) CDN",
		"address":            "104.16.10.20",
		"port":               0,
		"security":           "same",
		"sni":                "cdn.example.net",
		"http_host":          "app.example.net",
		"path":               "/cdn-ws",
		"fingerprint":        "firefox",
		"alpn":               []string{"h2", "http/1.1"},
		"pinned_cert_sha256": "deadbeef1234",
		"ech_config_list":    "ech.example.net",
		"allow_insecure":     true,
		"enabled":            true,
	})
	if h1Rec.Code != http.StatusCreated {
		t.Fatalf("create host 1 failed: %d %s", h1Rec.Code, h1Rec.Body.String())
	}
	var h1Resp struct {
		Host models.InboundHost `json:"host"`
	}
	_ = json.Unmarshal(h1Rec.Body.Bytes(), &h1Resp)

	h2Rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/hosts", cookies, csrf, map[string]any{
		"inbound_id": vlessInbID,
		"remark":     "{email} - Iran Tunnel",
		"address":    "185.20.30.40",
		"port":       2087,
		"security":   "none",
		"enabled":    true,
	})
	if h2Rec.Code != http.StatusCreated {
		t.Fatalf("create host 2 failed: %d %s", h2Rec.Code, h2Rec.Body.String())
	}
	var h2Resp struct {
		Host models.InboundHost `json:"host"`
	}
	_ = json.Unmarshal(h2Rec.Body.Bytes(), &h2Resp)

	listRec := doAuthedJSON(handler, http.MethodGet, fmt.Sprintf("%s/api/hosts?inbound_id=%d", superPath, vlessInbID), cookies, csrf, nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list hosts failed: %d", listRec.Code)
	}
	var listResp struct {
		Hosts []models.InboundHost `json:"hosts"`
	}
	_ = json.Unmarshal(listRec.Body.Bytes(), &listResp)
	if len(listResp.Hosts) != 2 {
		t.Fatalf("expected 2 hosts, got %d", len(listResp.Hosts))
	}

	reorderRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/hosts/reorder", cookies, csrf, map[string]any{
		"inbound_id": vlessInbID,
		"ids":        []string{h2Resp.Host.ID, h1Resp.Host.ID},
	})
	if reorderRec.Code != http.StatusOK {
		t.Fatalf("reorder hosts failed: %d %s", reorderRec.Code, reorderRec.Body.String())
	}

	multiExp := doAuthedJSON(handler, http.MethodGet, fmt.Sprintf("%s/api/clients/%d/export", superPath, vlessClientID), cookies, csrf, nil)
	if multiExp.Code != http.StatusOK {
		t.Fatalf("multi-host export failed: %d %s", multiExp.Code, multiExp.Body.String())
	}
	var multiData struct {
		Configs []exportedConfigItem `json:"configs"`
	}
	_ = json.Unmarshal(multiExp.Body.Bytes(), &multiData)
	if len(multiData.Configs) != 2 {
		t.Fatalf("expected 2 exported host configs, got %d", len(multiData.Configs))
	}

	uTunnel, err := url.Parse(multiData.Configs[0].ShareURI)
	if err != nil {
		t.Fatalf("parse tunnel uri: %v", err)
	}
	if uTunnel.Host != "185.20.30.40:2087" || uTunnel.Query().Get("security") != "none" || uTunnel.Fragment != "alice - Iran Tunnel" {
		t.Fatalf("unexpected tunnel uri: %s", multiData.Configs[0].ShareURI)
	}

	uCDN, err := url.Parse(multiData.Configs[1].ShareURI)
	if err != nil {
		t.Fatalf("parse cdn uri: %v", err)
	}
	qCDN := uCDN.Query()
	if uCDN.Host != "104.16.10.20:443" {
		t.Fatalf("expected inherited port 443 on CDN host, got %s", uCDN.Host)
	}
	if qCDN.Get("sni") != "cdn.example.net" || qCDN.Get("host") != "app.example.net" || qCDN.Get("path") != "/cdn-ws" {
		t.Fatalf("expected host/sni/path overrides, got %s", uCDN.RawQuery)
	}
	if qCDN.Get("fp") != "firefox" || qCDN.Get("alpn") != "h2,http/1.1" || qCDN.Get("pcs") != "deadbeef1234" || qCDN.Get("ech") != "ech.example.net" || qCDN.Get("allowInsecure") != "1" {
		t.Fatalf("expected tls advanced overrides, got %s", uCDN.RawQuery)
	}
	if uCDN.Fragment != "alice - vless-ws-main (de-fra-01) CDN" {
		t.Fatalf("unexpected interpolated remark: %q", uCDN.Fragment)
	}

	toggleRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/hosts/"+h2Resp.Host.ID+"/toggle", cookies, csrf, nil)
	if toggleRec.Code != http.StatusOK {
		t.Fatalf("toggle host failed: %d", toggleRec.Code)
	}

	afterToggleExp := doAuthedJSON(handler, http.MethodGet, fmt.Sprintf("%s/api/clients/%d/export", superPath, vlessClientID), cookies, csrf, nil)
	var afterToggleData struct {
		Configs []exportedConfigItem `json:"configs"`
	}
	_ = json.Unmarshal(afterToggleExp.Body.Bytes(), &afterToggleData)
	if len(afterToggleData.Configs) != 1 || afterToggleData.Configs[0].HostID != h1Resp.Host.ID {
		t.Fatalf("expected only enabled host 1 after toggle, got %+v", afterToggleData.Configs)
	}

	delRec := doAuthedJSON(handler, http.MethodDelete, superPath+"/api/hosts/"+h1Resp.Host.ID, cookies, csrf, nil)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete host failed: %d", delRec.Code)
	}

	wgRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", cookies, csrf, map[string]any{
		"node_id":     nodeID,
		"tag":         "wg-main",
		"protocol":    "wireguard",
		"listen_port": 51820,
		"enabled":     true,
		"settings": map[string]any{
			"interface_name": "wg0",
			"address_cidr":   "10.66.66.1/24",
			"mtu":            1420,
			"public_key":     "server-pub-key",
		},
	})
	if wgRec.Code != http.StatusCreated {
		t.Fatalf("create wg inbound failed: %d %s", wgRec.Code, wgRec.Body.String())
	}
	var wgInbResp struct {
		Inbound models.Inbound `json:"inbound"`
	}
	_ = json.Unmarshal(wgRec.Body.Bytes(), &wgInbResp)

	wgClRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/clients", cookies, csrf, map[string]any{
		"inbound_id":    wgInbResp.Inbound.ID,
		"email_or_name": "bob-wg",
		"max_devices":   1,
		"enabled":       true,
	})
	var wgClResp struct {
		Client models.Client `json:"client"`
	}
	_ = json.Unmarshal(wgClRec.Body.Bytes(), &wgClResp)

	_ = doAuthedJSON(handler, http.MethodPost, superPath+"/api/hosts", cookies, csrf, map[string]any{
		"inbound_id": wgInbResp.Inbound.ID,
		"remark":     "Iran WG Tunnel",
		"address":    "185.11.22.33",
		"port":       51999,
		"security":   "same",
		"enabled":    true,
	})

	wgExp := doAuthedJSON(handler, http.MethodGet, fmt.Sprintf("%s/api/clients/%d/export", superPath, wgClResp.Client.ID), cookies, csrf, nil)
	var wgExpData struct {
		Configs []exportedConfigItem `json:"configs"`
	}
	_ = json.Unmarshal(wgExp.Body.Bytes(), &wgExpData)
	if len(wgExpData.Configs) != 1 || !strings.Contains(wgExpData.Configs[0].Content, "Endpoint = 185.11.22.33:51999") {
		t.Fatalf("expected WireGuard Endpoint override, got %+v", wgExpData.Configs)
	}

	mtRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", cookies, csrf, map[string]any{
		"node_id":     nodeID,
		"tag":         "mtproto-main",
		"protocol":    "mtproto",
		"listen_port": 8443,
		"enabled":     true,
		"settings": map[string]any{
			"bare_secret":     "0123456789abcdef0123456789abcdef",
			"fake_tls_domain": "www.google.com",
		},
	})
	if mtRec.Code != http.StatusCreated {
		t.Fatalf("create mtproto inbound failed: %d %s", mtRec.Code, mtRec.Body.String())
	}
	var mtInbResp struct {
		Inbound models.Inbound `json:"inbound"`
	}
	_ = json.Unmarshal(mtRec.Body.Bytes(), &mtInbResp)

	mtClRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/clients", cookies, csrf, map[string]any{
		"inbound_id":    mtInbResp.Inbound.ID,
		"email_or_name": "carol-tg",
		"max_devices":   1,
		"enabled":       true,
	})
	var mtClResp struct {
		Client models.Client `json:"client"`
	}
	_ = json.Unmarshal(mtClRec.Body.Bytes(), &mtClResp)

	_ = doAuthedJSON(handler, http.MethodPost, superPath+"/api/hosts", cookies, csrf, map[string]any{
		"inbound_id": mtInbResp.Inbound.ID,
		"remark":     "TG Relay",
		"address":    "tg.relay.ir",
		"port":       9443,
		"security":   "same",
		"enabled":    true,
	})

	mtExp := doAuthedJSON(handler, http.MethodGet, fmt.Sprintf("%s/api/clients/%d/export", superPath, mtClResp.Client.ID), cookies, csrf, nil)
	var mtExpData struct {
		Configs []exportedConfigItem `json:"configs"`
	}
	_ = json.Unmarshal(mtExp.Body.Bytes(), &mtExpData)
	if len(mtExpData.Configs) != 2 ||
		!strings.Contains(mtExpData.Configs[0].ShareURI, "tg://proxy?server=tg.relay.ir&port=9443&secret=") ||
		!strings.Contains(mtExpData.Configs[1].ShareURI, "https://t.me/proxy?server=tg.relay.ir&port=9443&secret=") {
		t.Fatalf("expected MTProto tg://proxy and https://t.me/proxy overrides, got %+v", mtExpData.Configs)
	}
}
