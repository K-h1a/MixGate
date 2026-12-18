package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"testing"

	"mixgate/internal/models"
)

func TestParseOutboundURIsAndWGConf(t *testing.T) {
	vlessURI := "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PubKey123&sid=abcd&spx=%2F&type=tcp#de-reality"
	parsedVLESS, err := ParseOutboundURI(vlessURI)
	if err != nil {
		t.Fatalf("parse vless uri: %v", err)
	}
	if parsedVLESS.Protocol != "vless" || parsedVLESS.Tag != "de-reality" {
		t.Fatalf("unexpected vless meta: %+v", parsedVLESS)
	}
	vlessCfg, ok := parsedVLESS.Settings.(VLESSOutboundSettings)
	if !ok || vlessCfg.Address != "edge.example.com" || vlessCfg.Port != 443 || vlessCfg.Security != "reality" || vlessCfg.PublicKey != "PubKey123" || vlessCfg.ShortID != "abcd" {
		t.Fatalf("unexpected vless settings: %+v", parsedVLESS.Settings)
	}

	vmessObj := map[string]any{
		"v":    "2",
		"ps":   "nl-vmess",
		"add":  "nl.example.com",
		"port": "8443",
		"id":   "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		"aid":  "0",
		"scy":  "auto",
		"net":  "ws",
		"host": "cdn.example.com",
		"path": "/ws",
		"tls":  "tls",
		"sni":  "cdn.example.com",
		"alpn": "h2,http/1.1",
	}
	vmessJSON, _ := json.Marshal(vmessObj)
	vmessURI := "vmess://" + base64.StdEncoding.EncodeToString(vmessJSON)
	parsedVMess, err := ParseOutboundURI(vmessURI)
	if err != nil {
		t.Fatalf("parse vmess uri: %v", err)
	}
	if parsedVMess.Protocol != "vmess" || parsedVMess.Tag != "nl-vmess" {
		t.Fatalf("unexpected vmess meta: %+v", parsedVMess)
	}
	vmessCfg, ok := parsedVMess.Settings.(VMessOutboundSettings)
	if !ok || vmessCfg.Address != "nl.example.com" || vmessCfg.Port != 8443 || !vmessCfg.TLS || vmessCfg.Transport != "ws" || vmessCfg.Path != "/ws" {
		t.Fatalf("unexpected vmess settings: %+v", parsedVMess.Settings)
	}

	wgConf := `[Interface]
PrivateKey = PRIVKEY_WG_BASE64
Address = 10.77.0.2/32, fd00::2/128
MTU = 1380

[Peer]
PublicKey = PUBKEY_WG_BASE64
PresharedKey = PSK_WG_BASE64
Endpoint = 198.51.100.20:51820
AllowedIPs = 0.0.0.0/0, ::/0
`
	parsedWG, err := ParseOutboundURI(wgConf)
	if err != nil {
		t.Fatalf("parse wg conf: %v", err)
	}
	if parsedWG.Protocol != "wireguard" {
		t.Fatalf("expected wireguard protocol, got %s", parsedWG.Protocol)
	}
	wgCfg, ok := parsedWG.Settings.(WireGuardOutboundSettings)
	if !ok || wgCfg.SecretKey != "PRIVKEY_WG_BASE64" || wgCfg.PublicKey != "PUBKEY_WG_BASE64" || wgCfg.Endpoint != "198.51.100.20:51820" || wgCfg.MTU != 1380 || len(wgCfg.LocalAddresses) != 2 {
		t.Fatalf("unexpected wg settings: %+v", parsedWG.Settings)
	}

	warpConf := `[Interface]
PrivateKey = WARP_PRIV
Address = 172.16.0.2/32
MTU = 1280
Reserved = 12, 34, 56

[Peer]
PublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=
Endpoint = engage.cloudflareclient.com:2408
`
	parsedWARP, err := ParseOutboundURI(warpConf)
	if err != nil {
		t.Fatalf("parse warp conf: %v", err)
	}
	if parsedWARP.Protocol != "warp" {
		t.Fatalf("expected warp protocol, got %s", parsedWARP.Protocol)
	}
	warpCfg, ok := parsedWARP.Settings.(WARPOutboundSettings)
	if !ok || len(warpCfg.Reserved) != 3 || warpCfg.Reserved[0] != 12 || warpCfg.Reserved[1] != 34 || warpCfg.Reserved[2] != 56 {
		t.Fatalf("unexpected warp settings: %+v", parsedWARP.Settings)
	}

	if _, err := ParseOutboundURI("invalid://something"); err == nil {
		t.Fatalf("expected error on unsupported URI scheme")
	}
}

func TestPhase3OutboundsRoutingValidationAndIsolationAPI(t *testing.T) {
	_, store, handler, superPath, resPath := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	resCookies, resCSRF := loginSession(t, handler, resPath, "reseller", "ResellerPass123!")

	resOutRec := doAuthedJSON(handler, http.MethodGet, resPath+"/api/outbounds", resCookies, resCSRF, nil)
	if resOutRec.Code != http.StatusForbidden {
		t.Fatalf("expected reseller without outbound permission to get 403, got %d", resOutRec.Code)
	}
	resRouteRec := doAuthedJSON(handler, http.MethodGet, resPath+"/api/routing", resCookies, resCSRF, nil)
	if resRouteRec.Code != http.StatusForbidden {
		t.Fatalf("expected reseller without routing permission to get 403, got %d", resRouteRec.Code)
	}

	nodeA, err := store.CreateNode(context.Background(), &models.Node{
		NodeUUID:        "node-a-p3",
		Name:            "de-node-a",
		Host:            "198.51.100.1",
		AgentVersion:    "0.3.0",
		CertFingerprint: "fp-a",
		Status:          "online",
	})
	if err != nil {
		t.Fatalf("create node A: %v", err)
	}
	nodeB, err := store.CreateNode(context.Background(), &models.Node{
		NodeUUID:        "node-b-p3",
		Name:            "nl-node-b",
		Host:            "198.51.100.2",
		AgentVersion:    "0.3.0",
		CertFingerprint: "fp-b",
		Status:          "online",
	})
	if err != nil {
		t.Fatalf("create node B: %v", err)
	}

	inbARec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", cookies, csrf, map[string]any{
		"node_id":     nodeA,
		"tag":         "vless-a",
		"protocol":    "vless",
		"listen_port": 443,
		"enabled":     true,
		"settings":    map[string]any{"decryption": "none"},
	})
	if inbARec.Code != http.StatusCreated {
		t.Fatalf("create inbound A failed: %d %s", inbARec.Code, inbARec.Body.String())
	}
	var inbAResp struct {
		Inbound models.Inbound `json:"inbound"`
	}
	_ = json.Unmarshal(inbARec.Body.Bytes(), &inbAResp)
	inboundAID := inbAResp.Inbound.ID

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start test tcp listener: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	tcpAddr := ln.Addr().(*net.TCPAddr)

	outARec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/outbounds", cookies, csrf, map[string]any{
		"node_id":  nodeA,
		"tag":      "vless-out-a",
		"protocol": "vless",
		"enabled":  true,
		"settings": map[string]any{
			"address":    "127.0.0.1",
			"port":       tcpAddr.Port,
			"uuid":       "11111111-2222-3333-4444-555555555555",
			"encryption": "none",
			"transport":  "raw",
			"security":   "none",
		},
	})
	if outARec.Code != http.StatusCreated {
		t.Fatalf("create outbound A failed: %d %s", outARec.Code, outARec.Body.String())
	}
	var outAResp struct {
		Outbound models.Outbound `json:"outbound"`
	}
	_ = json.Unmarshal(outARec.Body.Bytes(), &outAResp)
	outboundAID := outAResp.Outbound.ID

	if outAResp.Outbound.BoundInboundsCount != 0 {
		t.Fatalf("expected unused outbound bound_inbounds_count=0, got %d", outAResp.Outbound.BoundInboundsCount)
	}

	testRec := doAuthedJSON(handler, http.MethodPost, fmt.Sprintf("%s/api/outbounds/%d/test", superPath, outboundAID), cookies, csrf, nil)
	if testRec.Code != http.StatusOK {
		t.Fatalf("test outbound failed: %d %s", testRec.Code, testRec.Body.String())
	}
	var testResp struct {
		Reachable bool            `json:"reachable"`
		PingMs    int             `json:"ping_ms"`
		Outbound  models.Outbound `json:"outbound"`
	}
	_ = json.Unmarshal(testRec.Body.Bytes(), &testResp)
	if !testResp.Reachable || testResp.PingMs < 1 || testResp.Outbound.LastPingMs == nil {
		t.Fatalf("expected reachable outbound test result with persisted ping, got %+v", testResp)
	}

	outBRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/outbounds", cookies, csrf, map[string]any{
		"node_id":  nodeB,
		"tag":      "warp-out-b",
		"protocol": "warp",
		"enabled":  true,
		"settings": map[string]any{
			"secretKey": "WARP_SECRET_B",
			"reserved":  []int{1, 2, 3},
		},
	})
	if outBRec.Code != http.StatusCreated {
		t.Fatalf("create outbound B failed: %d %s", outBRec.Code, outBRec.Body.String())
	}
	var outBResp struct {
		Outbound models.Outbound `json:"outbound"`
	}
	_ = json.Unmarshal(outBRec.Body.Bytes(), &outBResp)
	outboundBID := outBResp.Outbound.ID

	crossNodeRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/routing", cookies, csrf, map[string]any{
		"node_id":     nodeA,
		"inbound_id":  inboundAID,
		"outbound_id": outboundBID,
		"enabled":     true,
	})
	if crossNodeRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on cross-node inbound/outbound binding, got %d %s", crossNodeRec.Code, crossNodeRec.Body.String())
	}

	crossWarpRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/routing", cookies, csrf, map[string]any{
		"node_id":          nodeA,
		"inbound_id":       inboundAID,
		"use_warp":         true,
		"warp_outbound_id": outboundBID,
		"enabled":          true,
	})
	if crossWarpRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on cross-node warp outbound binding, got %d %s", crossWarpRec.Code, crossWarpRec.Body.String())
	}

	badCIDRRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/routing", cookies, csrf, map[string]any{
		"node_id":      nodeA,
		"inbound_id":   inboundAID,
		"outbound_id":  outboundAID,
		"ip_blacklist": []string{"999.999.1.1/32"},
		"enabled":      true,
	})
	if badCIDRRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid blacklist CIDR, got %d %s", badCIDRRec.Code, badCIDRRec.Body.String())
	}

	badWLRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/routing", cookies, csrf, map[string]any{
		"node_id":      nodeA,
		"inbound_id":   inboundAID,
		"outbound_id":  outboundAID,
		"ip_whitelist": []string{"not-an-ip"},
		"enabled":      true,
	})
	if badWLRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid whitelist IP, got %d %s", badWLRec.Code, badWLRec.Body.String())
	}

	goodRuleRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/routing", cookies, csrf, map[string]any{
		"node_id":           nodeA,
		"inbound_id":        inboundAID,
		"outbound_id":       outboundAID,
		"ip_blacklist":      []string{"203.0.113.0/24", "198.51.100.99"},
		"ip_whitelist":      []string{"1.1.1.1/32", "2606:4700:4700::1111"},
		"whitelist_mode":    "direct_bypass",
		"block_private_ips": true,
		"enabled":           true,
	})
	if goodRuleRec.Code != http.StatusCreated {
		t.Fatalf("create valid routing rule failed: %d %s", goodRuleRec.Code, goodRuleRec.Body.String())
	}

	listOutARec := doAuthedJSON(handler, http.MethodGet, fmt.Sprintf("%s/api/outbounds?node_id=%d", superPath, nodeA), cookies, csrf, nil)
	if listOutARec.Code != http.StatusOK {
		t.Fatalf("list outbounds node A failed: %d", listOutARec.Code)
	}
	var listOutA struct {
		Outbounds []models.Outbound `json:"outbounds"`
	}
	_ = json.Unmarshal(listOutARec.Body.Bytes(), &listOutA)
	if len(listOutA.Outbounds) != 1 || listOutA.Outbounds[0].BoundInboundsCount != 1 {
		t.Fatalf("expected outbound A bound_inbounds_count=1, got %+v", listOutA.Outbounds)
	}
}
