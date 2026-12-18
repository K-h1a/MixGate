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
	"mixgate/internal/publicapi"
	"mixgate/internal/subserver"
)

func TestEditInboundPropagatesToExistingClientsHostsTunnelsAndSub(t *testing.T) {
	ctx := context.Background()
	srv, store, handler, superPath, _ := setupPhase2Server(t)

	ca, err := pki.EnsureCA(ctx, store, "", "127.0.0.1")
	if err != nil {
		t.Fatalf("ensure CA: %v", err)
	}
	hub := agenthub.NewHub(store, ca)
	srv.SetControlPlane(ca, hub)

	subSrv := subserver.New(subserver.Options{
		Host:     "127.0.0.1",
		Port:     2096,
		Store:    store,
		Config:   srv.cfg,
		Exporter: srv,
	})
	subHandler := subSrv.Handler()

	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")

	foreignID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID: "v040-foreign-node",
		Name:     "de-frankfurt",
		Host:     "198.51.100.40",
		NodeRole: models.NodeRoleMix,
		Status:   "online",
	})
	if err != nil {
		t.Fatalf("create foreign node: %v", err)
	}
	iranID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID: "v040-iran-relay",
		Name:     "ir-tehran",
		Host:     "95.38.150.6",
		NodeRole: models.NodeRoleMixel,
		Status:   "online",
	})
	if err != nil {
		t.Fatalf("create iran node: %v", err)
	}

	vlessRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", cookies, csrf, map[string]any{
		"node_id":     foreignID,
		"tag":         "vless-rel-sync",
		"protocol":    "vless",
		"listen_port": 24443,
		"settings": map[string]any{
			"decryption": "none",
			"flow":       "xtls-rprx-vision",
			"stream": map[string]any{
				"network":  "raw",
				"security": "reality",
				"reality": map[string]any{
					"dest":         "www.microsoft.com:443",
					"server_names": []string{"www.microsoft.com"},
					"short_ids":    []string{"aaaa1111"},
					"fingerprint":  "chrome",
				},
			},
		},
		"enabled": true,
	})
	if vlessRec.Code != http.StatusCreated {
		t.Fatalf("create vless inbound: %d %s", vlessRec.Code, vlessRec.Body.String())
	}
	var vlessResp struct {
		Inbound models.Inbound `json:"inbound"`
	}
	_ = json.Unmarshal(vlessRec.Body.Bytes(), &vlessResp)
	vlessID := vlessResp.Inbound.ID

	wgRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", cookies, csrf, map[string]any{
		"node_id":     foreignID,
		"tag":         "wg-sync",
		"protocol":    "wireguard",
		"listen_port": 51820,
		"settings": map[string]any{
			"interface_name": "wg10",
			"address_cidr":   "10.88.0.1/24",
			"mtu":            1420,
			"dns":            "1.1.1.1",
		},
		"enabled": true,
	})
	if wgRec.Code != http.StatusCreated {
		t.Fatalf("create wg inbound: %d %s", wgRec.Code, wgRec.Body.String())
	}
	var wgResp struct {
		Inbound models.Inbound `json:"inbound"`
	}
	_ = json.Unmarshal(wgRec.Body.Bytes(), &wgResp)
	wgID := wgResp.Inbound.ID

	clRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/clients", cookies, csrf, map[string]any{
		"inbound_ids":   []int64{vlessID, wgID},
		"email_or_name": "sync-test-user",
		"max_devices":   1,
		"enabled":       true,
	})
	if clRec.Code != http.StatusCreated {
		t.Fatalf("create client: %d %s", clRec.Code, clRec.Body.String())
	}
	var clResp struct {
		Client models.Client `json:"client"`
	}
	_ = json.Unmarshal(clRec.Body.Bytes(), &clResp)
	client := clResp.Client

	hostRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/hosts", cookies, csrf, map[string]any{
		"inbound_id": vlessID,
		"remark":     "Direct DE",
		"address":    "de.example.com",
		"port":       24443,
		"security":   "same",
		"enabled":    true,
	})
	if hostRec.Code != http.StatusCreated {
		t.Fatalf("create host: %d %s", hostRec.Code, hostRec.Body.String())
	}
	var hostResp struct {
		Host models.InboundHost `json:"host"`
	}
	_ = json.Unmarshal(hostRec.Body.Bytes(), &hostResp)

	tunRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/tunnels", cookies, csrf, map[string]any{
		"name":            "sync-vless-tun",
		"iran_node_id":    iranID,
		"foreign_node_id": foreignID,
		"inbound_id":      vlessID,
		"engine":          "native",
		"mode":            "tcpmux",
		"listen_port":     26704,
		"target_port":     24443,
		"transport_port":  44379,
		"enabled":         true,
	})
	if tunRec.Code != http.StatusCreated {
		t.Fatalf("create tunnel: %d %s", tunRec.Code, tunRec.Body.String())
	}
	var tunResp struct {
		Tunnel models.Tunnel `json:"tunnel"`
	}
	_ = json.Unmarshal(tunRec.Body.Bytes(), &tunResp)

	editVlessRec := doAuthedJSON(handler, http.MethodPut, fmt.Sprintf("%s/api/inbounds/%d", superPath, vlessID), cookies, csrf, map[string]any{
		"listen_port": 34443,
		"settings": map[string]any{
			"decryption": "none",
			"flow":       "xtls-rprx-vision",
			"stream": map[string]any{
				"network":  "grpc",
				"security": "reality",
				"grpc": map[string]any{
					"service_name": "v040grpc",
				},
				"reality": map[string]any{
					"dest":         "www.apple.com:443",
					"server_names": []string{"www.apple.com"},
					"short_ids":    []string{"beef9999"},
					"fingerprint":  "safari",
				},
			},
		},
	})
	if editVlessRec.Code != http.StatusOK {
		t.Fatalf("edit vless inbound: %d %s", editVlessRec.Code, editVlessRec.Body.String())
	}

	editWGRec := doAuthedJSON(handler, http.MethodPut, fmt.Sprintf("%s/api/inbounds/%d", superPath, wgID), cookies, csrf, map[string]any{
		"listen_port": 52820,
		"settings": map[string]any{
			"interface_name": "wg10",
			"address_cidr":   "10.99.0.1/24",
			"mtu":            1280,
			"dns":            "9.9.9.9",
		},
	})
	if editWGRec.Code != http.StatusOK {
		t.Fatalf("edit wg inbound: %d %s", editWGRec.Code, editWGRec.Body.String())
	}

	expRec := doAuthedJSON(handler, http.MethodGet, fmt.Sprintf("%s/api/clients/%d/export", superPath, client.ID), cookies, csrf, nil)
	if expRec.Code != http.StatusOK {
		t.Fatalf("export client: %d %s", expRec.Code, expRec.Body.String())
	}
	var expResp struct {
		Configs []models.ExportedConfigItem `json:"configs"`
	}
	_ = json.Unmarshal(expRec.Body.Bytes(), &expResp)

	foundVless := false
	foundWG := false
	for _, cfg := range expResp.Configs {
		if cfg.Protocol == "vless" {
			foundVless = true
			if !strings.Contains(cfg.ShareURI, ":34443?") {
				t.Fatalf("expected updated VLESS port 34443 in export URI, got %s", cfg.ShareURI)
			}
			if !strings.Contains(cfg.ShareURI, "sni=www.apple.com") {
				t.Fatalf("expected updated SNI www.apple.com in export URI, got %s", cfg.ShareURI)
			}
			if !strings.Contains(cfg.ShareURI, "sid=beef9999") {
				t.Fatalf("expected updated shortId beef9999 in export URI, got %s", cfg.ShareURI)
			}
			if strings.Contains(cfg.ShareURI, "flow=xtls-rprx-vision") {
				t.Fatalf("expected flow to be cleared when switched to WS transport, got %s", cfg.ShareURI)
			}
		}
		if cfg.Protocol == "wireguard" {
			foundWG = true
			if !strings.Contains(cfg.Content, "MTU = 1280") {
				t.Fatalf("expected updated WG MTU 1280 in export, got:\n%s", cfg.Content)
			}
			if !strings.Contains(cfg.Content, ":52820") {
				t.Fatalf("expected updated WG port 52820 in export, got:\n%s", cfg.Content)
			}
			if !strings.Contains(cfg.Content, "Address = 10.99.0.") {
				t.Fatalf("expected re-allocated WG IP inside new subnet 10.99.0.0/24, got:\n%s", cfg.Content)
			}
		}
	}
	if !foundVless || !foundWG {
		t.Fatalf("expected both VLESS and WG exports, got %+v", expResp.Configs)
	}

	subReq := httptest.NewRequest(http.MethodGet, "/sub/"+client.SubToken, nil)
	subReq.Header.Set("User-Agent", "v2rayNG/1.9")
	subRec := httptest.NewRecorder()
	subHandler.ServeHTTP(subRec, subReq)
	if subRec.Code != http.StatusOK {
		t.Fatalf("subscription fetch failed: %d %s", subRec.Code, subRec.Body.String())
	}
	decodedSub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(subRec.Body.String()))
	if err != nil {
		t.Fatalf("decode subscription base64: %v", err)
	}
	subText := string(decodedSub)
	if !strings.Contains(subText, ":34443?") || !strings.Contains(subText, "sni=www.apple.com") || !strings.Contains(subText, "sid=beef9999") {
		t.Fatalf("subscription output did not reflect updated inbound:\n%s", subText)
	}

	reloadedHost, err := store.GetInboundHostByID(ctx, hostResp.Host.ID)
	if err != nil {
		t.Fatalf("reload host: %v", err)
	}
	if reloadedHost.Port != 34443 {
		t.Fatalf("expected managed host port cascaded to 34443, got %d", reloadedHost.Port)
	}

	reloadedTun, err := store.GetTunnelByID(ctx, tunResp.Tunnel.ID)
	if err != nil {
		t.Fatalf("reload tunnel: %v", err)
	}
	if reloadedTun.TargetPort != 34443 {
		t.Fatalf("expected tunnel target_port cascaded to 34443, got %d", reloadedTun.TargetPort)
	}

	syncState, err := hub.BuildSyncState(ctx, foreignID)
	if err != nil {
		t.Fatalf("BuildSyncState: %v", err)
	}
	checkedVlessSync := false
	checkedWGSync := false
	for _, inb := range syncState.Inbounds {
		if inb.InboundID == vlessID {
			checkedVlessSync = true
			if inb.ListenPort != 34443 {
				t.Fatalf("node_mix sync state has stale VLESS port %d", inb.ListenPort)
			}
			if len(inb.Clients) != 1 || strings.Contains(string(inb.Clients[0].Config), "xtls-rprx-vision") {
				t.Fatalf("node_mix sync client still has stale flow: %s", string(inb.Clients[0].Config))
			}
		}
		if inb.InboundID == wgID {
			checkedWGSync = true
			if inb.ListenPort != 52820 {
				t.Fatalf("node_mix sync state has stale WG port %d", inb.ListenPort)
			}
			if len(inb.Clients) != 1 || !strings.Contains(string(inb.Clients[0].Config), "10.99.0.") {
				t.Fatalf("node_mix sync WG client missing new subnet IP: %s", string(inb.Clients[0].Config))
			}
		}
	}
	if !checkedVlessSync || !checkedWGSync {
		t.Fatalf("expected both VLESS and WG inbounds in node_mix sync state")
	}

	mixelSync, err := hub.BuildSyncTunnels(ctx, iranID)
	if err != nil {
		t.Fatalf("BuildSyncTunnels mixel: %v", err)
	}
	if len(mixelSync.Tunnels) != 1 || mixelSync.Tunnels[0].TargetPort != 34443 {
		t.Fatalf("expected mixel sync tunnels to reflect target_port 34443, got %+v", mixelSync.Tunnels)
	}
}

func TestMultiEngineTunnelsAPIAndRatholeNoiseAutoKeygen(t *testing.T) {
	ctx := context.Background()
	_, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")

	foreignID, _ := store.CreateNode(ctx, &models.Node{
		NodeUUID: "eng-foreign-1",
		Name:     "nl-exit",
		Host:     "198.51.100.88",
		NodeRole: models.NodeRoleMix,
		Status:   "online",
	})
	iranID, _ := store.CreateNode(ctx, &models.Node{
		NodeUUID: "eng-iran-1",
		Name:     "ir-relay",
		Host:     "95.38.150.9",
		NodeRole: models.NodeRoleMixel,
		Status:   "online",
	})

	cases := []struct {
		name       string
		engine     string
		mode       string
		listenPort int
		transPort  int
	}{
		{name: "native-quic", engine: "native", mode: "udp_quic", listenPort: 21001, transPort: 31001},
		{name: "backhaul-wssmux", engine: "backhaul", mode: "wssmux", listenPort: 21002, transPort: 31002},
		{name: "rathole-noise", engine: "rathole", mode: "noise", listenPort: 21003, transPort: 31003},
		{name: "gost-mwss", engine: "gost", mode: "relay+mwss", listenPort: 21004, transPort: 31004},
	}

	for _, tc := range cases {
		rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/tunnels", cookies, csrf, map[string]any{
			"name":                tc.name,
			"iran_node_id":        iranID,
			"foreign_node_id":     foreignID,
			"engine":              tc.engine,
			"mode":                tc.mode,
			"carry_tcp":           true,
			"carry_udp":           true,
			"listen_port":         tc.listenPort,
			"target_port":         443,
			"transport_port":      tc.transPort,
			"traffic_limit_bytes": int64(107374182400),
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %s tunnel failed (%d): %s", tc.name, rec.Code, rec.Body.String())
		}
		var resp struct {
			Tunnel models.Tunnel `json:"tunnel"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if resp.Tunnel.Engine != tc.engine || resp.Tunnel.Mode != tc.mode {
			t.Fatalf("unexpected engine/mode for %s: got %s/%s", tc.name, resp.Tunnel.Engine, resp.Tunnel.Mode)
		}
		if tc.engine == "rathole" && tc.mode == "noise" {
			if resp.Tunnel.Config.NoisePrivateKey == "" || resp.Tunnel.Config.NoisePublicKey == "" {
				t.Fatalf("expected rathole noise tunnel to auto-generate Curve25519 keypair")
			}
		}
	}
}

func TestOpenAPISpecDocumentsAllCoreRoutes(t *testing.T) {
	spec := BuildOpenAPISpecHelper()
	if spec["openapi"] != "3.1.0" {
		t.Fatalf("expected openapi 3.1.0, got %v", spec["openapi"])
	}
	paths, ok := spec["paths"].(map[string]any)
	if !ok {
		t.Fatalf("paths missing from openapi spec")
	}
	requiredPaths := []string{
		"/api/auth/login",
		"/api/auth/logout",
		"/api/auth/totp/setup",
		"/api/dashboard/info",
		"/api/system/releases",
		"/api/system/panel-version",
		"/api/settings/restart-panel",
		"/api/nodes",
		"/api/nodes/{id}/update",
		"/api/nodes/update-all",
		"/api/nodes/{id}/xray-version",
		"/api/nodes/{id}/engines/install",
		"/api/nodes/{id}/restart-engine",
		"/api/tunnels",
		"/api/tunnels/{id}",
		"/api/tunnels/{id}/test",
		"/api/inbounds",
		"/api/inbounds/{id}",
		"/api/inbounds/probe-reality",
		"/api/autoconfig/analyze",
		"/api/autoconfig/apply",
		"/api/hosts",
		"/api/clients",
		"/api/clients/bulk",
		"/api/clients/{id}/export",
		"/api/client-groups",
		"/api/outbounds",
		"/api/routing",
		"/api/migration/preview",
		"/api/migration/execute",
		"/api/settings/backup/download",
		"/api/settings/backup/restore",
		"/api/settings/telegram/backup-now",
		"/api/v1/info",
		"/api/v1/nodes",
		"/api/v1/inbounds",
		"/api/v1/clients",
		"/api/v1/tunnels",
		"/api/v1/admins",
	}
	for _, p := range requiredPaths {
		if _, exists := paths[p]; !exists {
			t.Fatalf("OpenAPI spec missing required route %q", p)
		}
	}
}

func BuildOpenAPISpecHelper() map[string]any {
	return publicapi.BuildOpenAPISpec()
}
