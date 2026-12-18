package api

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"mixgate/internal/models"
	"mixgate/internal/pki"
)

func TestPhase4MixelEnrollmentRoleSeparationTunnelsAndAutoConfig(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")

	tokRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/nodes/enroll-token", cookies, csrf, map[string]any{
		"node_name":   "ir-tehran-01",
		"target_type": "mixel",
	})
	if tokRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for mixel enroll token, got %d: %s", tokRec.Code, tokRec.Body.String())
	}
	var tokResp struct {
		Token      string `json:"token"`
		TargetType string `json:"target_type"`
		Command    string `json:"command"`
	}
	if err := json.Unmarshal(tokRec.Body.Bytes(), &tokResp); err != nil {
		t.Fatalf("decode token resp: %v", err)
	}
	if tokResp.TargetType != "mixel" || !strings.Contains(tokResp.Command, "/api/bootstrap/mixel/") {
		t.Fatalf("unexpected mixel enroll token response: %+v", tokResp)
	}

	_, csrPEM, err := pki.GenerateClientKeyAndCSR("mixel", 2048)
	if err != nil {
		t.Fatalf("generate csr: %v", err)
	}
	enrollBody, _ := json.Marshal(map[string]any{
		"token":         tokResp.Token,
		"csr_pem":       string(csrPEM),
		"host":          "185.10.20.30",
		"agent_version": "0.4.0-mixel",
	})
	enrollReq := httptest.NewRequest(http.MethodPost, "/api/enroll", bytes.NewReader(enrollBody))
	enrollReq.Header.Set("Content-Type", "application/json")
	enrollRec := httptest.NewRecorder()
	handler.ServeHTTP(enrollRec, enrollReq)
	if enrollRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on mixel enroll, got %d: %s", enrollRec.Code, enrollRec.Body.String())
	}

	var enrollResp struct {
		NodeID        int64  `json:"node_id"`
		ClientCertPEM string `json:"client_cert_pem"`
	}
	if err := json.Unmarshal(enrollRec.Body.Bytes(), &enrollResp); err != nil {
		t.Fatalf("decode enroll resp: %v", err)
	}
	block, _ := pem.Decode([]byte(enrollResp.ClientCertPEM))
	if block == nil {
		t.Fatalf("failed to decode signed mixel cert PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse signed cert: %v", err)
	}
	if role := pki.ExtractAgentRole(cert); role != "mixel" {
		t.Fatalf("expected cert OU role=mixel, got %q (OUs=%v)", role, cert.Subject.OrganizationalUnit)
	}

	reuseReq := httptest.NewRequest(http.MethodPost, "/api/enroll", bytes.NewReader(enrollBody))
	reuseReq.Header.Set("Content-Type", "application/json")
	reuseRec := httptest.NewRecorder()
	handler.ServeHTTP(reuseRec, reuseReq)
	if reuseRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on reused mixel enroll token, got %d", reuseRec.Code)
	}

	mixelNode, err := store.GetNodeByID(context.Background(), enrollResp.NodeID)
	if err != nil || mixelNode.NodeRole != models.NodeRoleMixel {
		t.Fatalf("expected stored node_role=mixel, got %+v err=%v", mixelNode, err)
	}

	badInbRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", cookies, csrf, map[string]any{
		"node_id":     mixelNode.ID,
		"tag":         "should-fail-wg",
		"protocol":    "wireguard",
		"listen_port": 51820,
		"settings":    map[string]any{},
		"enabled":     true,
	})
	if badInbRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when creating inbound on mixel node, got %d: %s", badInbRec.Code, badInbRec.Body.String())
	}

	badOutRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/outbounds", cookies, csrf, map[string]any{
		"node_id":  mixelNode.ID,
		"tag":      "should-fail-ob",
		"protocol": "vless",
		"settings": map[string]any{"address": "1.2.3.4", "port": 443, "uuid": "11111111-2222-3333-4444-555555555555"},
	})
	if badOutRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when creating outbound on mixel node, got %d: %s", badOutRec.Code, badOutRec.Body.String())
	}

	foreignID, err := store.CreateNode(context.Background(), &models.Node{
		NodeUUID:        "foreign-p4-uuid",
		Name:            "de-frankfurt-01",
		Host:            "198.51.100.55",
		NodeRole:        models.NodeRoleMix,
		AgentVersion:    "0.4.0",
		CertFingerprint: "fp-foreign-p4",
		Status:          "online",
	})
	if err != nil {
		t.Fatalf("create foreign node: %v", err)
	}

	inbRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", cookies, csrf, map[string]any{
		"node_id":     foreignID,
		"tag":         "wg-de-main",
		"protocol":    "wireguard",
		"listen_port": 51820,
		"settings":    map[string]any{},
		"enabled":     true,
	})
	if inbRec.Code != http.StatusCreated {
		t.Fatalf("create foreign inbound failed (%d): %s", inbRec.Code, inbRec.Body.String())
	}
	var inbResp struct {
		Inbound models.Inbound `json:"inbound"`
	}
	_ = json.Unmarshal(inbRec.Body.Bytes(), &inbResp)

	tunCreateRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/tunnels", cookies, csrf, map[string]any{
		"name":             "ir-to-de-wg",
		"iran_node_id":     mixelNode.ID,
		"foreign_node_id":  foreignID,
		"inbound_id":       inbResp.Inbound.ID,
		"mode":             "tcp_mux",
		"protocol":         "udp",
		"listen_port":      44300,
		"target_port":      51820,
		"mtu":              1280,
		"keepalive_sec":    25,
		"mux_conns":        4,
		"obfs_tls":         true,
		"auto_create_host": true,
	})
	if tunCreateRec.Code != http.StatusCreated {
		t.Fatalf("create tunnel failed (%d): %s", tunCreateRec.Code, tunCreateRec.Body.String())
	}
	var tunCreateResp struct {
		Tunnel   models.Tunnel       `json:"tunnel"`
		AutoHost *models.InboundHost `json:"auto_host"`
	}
	_ = json.Unmarshal(tunCreateRec.Body.Bytes(), &tunCreateResp)
	if tunCreateResp.Tunnel.ID == 0 || tunCreateResp.Tunnel.TransportPort == 0 {
		t.Fatalf("expected valid tunnel with auto-allocated transport_port, got %+v", tunCreateResp.Tunnel)
	}
	if tunCreateResp.AutoHost == nil || tunCreateResp.AutoHost.Address != "185.10.20.30" || tunCreateResp.AutoHost.Port != 44300 {
		t.Fatalf("expected auto-created managed host pointing to iran relay, got %+v", tunCreateResp.AutoHost)
	}

	conflictRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/tunnels", cookies, csrf, map[string]any{
		"name":            "ir-to-de-conflict",
		"iran_node_id":    mixelNode.ID,
		"foreign_node_id": foreignID,
		"mode":            "udp_direct",
		"listen_port":     44300,
		"target_port":     51820,
	})
	if conflictRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate iran listen_port, got %d: %s", conflictRec.Code, conflictRec.Body.String())
	}

	validPairs := []struct {
		mode     string
		protocol string
	}{
		{mode: "tcp", protocol: "tcp"},
		{mode: "tcpmux", protocol: "tcp"},
		{mode: "tcpmux", protocol: "both"},
		{mode: "wssmux", protocol: "tcp"},
		{mode: "stealth", protocol: "both"},
		{mode: "udp_kcp", protocol: "both"},
	}
	for idx, pair := range validPairs {
		okRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/tunnels", cookies, csrf, map[string]any{
			"name":            fmt.Sprintf("valid-pair-%d", idx),
			"iran_node_id":    mixelNode.ID,
			"foreign_node_id": foreignID,
			"mode":            pair.mode,
			"protocol":        pair.protocol,
			"preset":          "turbo",
			"listen_port":     44400 + idx,
			"target_port":     51820,
		})
		if okRec.Code != http.StatusCreated {
			t.Fatalf("expected 201 for mode=%s protocol=%s, got %d: %s", pair.mode, pair.protocol, okRec.Code, okRec.Body.String())
		}
		var created struct {
			Tunnel models.Tunnel `json:"tunnel"`
		}
		_ = json.Unmarshal(okRec.Body.Bytes(), &created)
		_ = doAuthedJSON(handler, http.MethodDelete, fmt.Sprintf("%s/api/tunnels/%d", superPath, created.Tunnel.ID), cookies, csrf, nil)
	}

	badModeRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/tunnels", cookies, csrf, map[string]any{
		"name":            "bad-mode-tun",
		"iran_node_id":    mixelNode.ID,
		"foreign_node_id": foreignID,
		"mode":            "unknown_proto",
		"listen_port":     44499,
		"target_port":     51820,
	})
	if badModeRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid mode, got %d: %s", badModeRec.Code, badModeRec.Body.String())
	}

	testTunRec := doAuthedJSON(handler, http.MethodPost, fmt.Sprintf("%s/api/tunnels/%d/test", superPath, tunCreateResp.Tunnel.ID), cookies, csrf, nil)
	if testTunRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on tunnel test endpoint, got %d: %s", testTunRec.Code, testTunRec.Body.String())
	}

	directTCPRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/tunnels", cookies, csrf, map[string]any{
		"name":            "ir-to-de-direct-tcp",
		"iran_node_id":    mixelNode.ID,
		"foreign_node_id": foreignID,
		"mode":            "udp_direct",
		"protocol":        "tcp",
		"listen_port":     44500,
		"target_port":     443,
	})
	if directTCPRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for udp_direct+tcp, got %d: %s", directTCPRec.Code, directTCPRec.Body.String())
	}
	var directTCPResp struct {
		Tunnel models.Tunnel `json:"tunnel"`
	}
	_ = json.Unmarshal(directTCPRec.Body.Bytes(), &directTCPResp)
	if directTCPResp.Tunnel.MTU != 1420 || directTCPResp.Tunnel.Protocol != "tcp" {
		t.Fatalf("expected direct tcp default mtu=1420 and protocol=tcp, got %+v", directTCPResp.Tunnel)
	}
	_ = doAuthedJSON(handler, http.MethodDelete, fmt.Sprintf("%s/api/tunnels/%d", superPath, directTCPResp.Tunnel.ID), cookies, csrf, nil)

	toggleRec := doAuthedJSON(handler, http.MethodPost, fmt.Sprintf("%s/api/tunnels/%d/toggle", superPath, tunCreateResp.Tunnel.ID), cookies, csrf, nil)
	if toggleRec.Code != http.StatusOK {
		t.Fatalf("toggle tunnel failed (%d): %s", toggleRec.Code, toggleRec.Body.String())
	}

	delRec := doAuthedJSON(handler, http.MethodDelete, fmt.Sprintf("%s/api/tunnels/%d", superPath, tunCreateResp.Tunnel.ID), cookies, csrf, nil)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete tunnel failed (%d): %s", delRec.Code, delRec.Body.String())
	}
	if _, err := store.GetInboundHostByID(context.Background(), tunCreateResp.AutoHost.ID); err == nil {
		t.Fatalf("expected auto-created host to be cleaned up when tunnel is deleted")
	}

	analyzeRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/autoconfig/analyze", cookies, csrf, map[string]any{
		"foreign_node_id": foreignID,
		"iran_node_id":    mixelNode.ID,
		"desired_profile": "hybrid_wg_reality",
	})
	if analyzeRec.Code != http.StatusOK {
		t.Fatalf("autoconfig analyze failed (%d): %s", analyzeRec.Code, analyzeRec.Body.String())
	}
	var analyzeResp struct {
		Plan autoConfigPlan `json:"plan"`
	}
	_ = json.Unmarshal(analyzeRec.Body.Bytes(), &analyzeResp)
	if len(analyzeResp.Plan.RecommendedInbounds) != 2 || analyzeResp.Plan.RecommendedTunnel == nil {
		t.Fatalf("expected 2 inbounds + 1 tunnel in hybrid plan, got %+v", analyzeResp.Plan)
	}
	if analyzeResp.Plan.OptimalMTU != 1280 && analyzeResp.Plan.OptimalMTU != 1340 {
		t.Fatalf("unexpected tunneled optimal MTU: %d", analyzeResp.Plan.OptimalMTU)
	}

	applyRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/autoconfig/apply", cookies, csrf, map[string]any{
		"foreign_node_id": foreignID,
		"iran_node_id":    mixelNode.ID,
		"desired_profile": "amneziawg",
	})
	if applyRec.Code != http.StatusCreated {
		t.Fatalf("autoconfig apply failed (%d): %s", applyRec.Code, applyRec.Body.String())
	}
	var applyResp struct {
		Inbounds []models.Inbound     `json:"inbounds"`
		Tunnel   *models.Tunnel       `json:"tunnel"`
		Hosts    []models.InboundHost `json:"hosts"`
	}
	_ = json.Unmarshal(applyRec.Body.Bytes(), &applyResp)
	if len(applyResp.Inbounds) != 1 || applyResp.Inbounds[0].Protocol != "amneziawg" {
		t.Fatalf("expected 1 created amneziawg inbound, got %+v", applyResp.Inbounds)
	}
	if applyResp.Tunnel == nil || applyResp.Tunnel.IranNodeID != mixelNode.ID || applyResp.Tunnel.ForeignNodeID != foreignID {
		t.Fatalf("expected created tunnel linking mixel and foreign node, got %+v", applyResp.Tunnel)
	}
	if len(applyResp.Hosts) != 1 || applyResp.Hosts[0].Address != mixelNode.Host {
		t.Fatalf("expected 1 auto-created managed host pointing to mixel host, got %+v", applyResp.Hosts)
	}
}
