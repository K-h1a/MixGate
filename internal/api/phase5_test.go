package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"mixgate/internal/integrations/mixgatefed"
	"mixgate/internal/models"
)

func TestPhase5MixGateFederationRBACAndNodeScoping(t *testing.T) {
	_, remoteStore, remoteHandler, remoteSuperPath, _ := setupPhase2Server(t)
	remoteCookies, remoteCSRF := loginSession(t, remoteHandler, remoteSuperPath, "super", "SuperPass123!")

	ctx := context.Background()
	nodeAID, err := remoteStore.CreateNode(ctx, &models.Node{
		NodeUUID: "node-a-uuid",
		Name:     "de-node-a",
		Host:     "10.10.1.1",
		NodeRole: models.NodeRoleMix,
		Status:   "online",
		CPUUsage: 20,
		RAMUsage: 40,
	})
	if err != nil {
		t.Fatalf("create node A: %v", err)
	}
	nodeBID, err := remoteStore.CreateNode(ctx, &models.Node{
		NodeUUID: "node-b-uuid",
		Name:     "nl-node-b",
		Host:     "10.10.1.2",
		NodeRole: models.NodeRoleMix,
		Status:   "online",
		CPUUsage: 30,
		RAMUsage: 50,
	})
	if err != nil {
		t.Fatalf("create node B: %v", err)
	}

	inbARec := doAuthedJSON(remoteHandler, http.MethodPost, remoteSuperPath+"/api/inbounds", remoteCookies, remoteCSRF, map[string]any{
		"node_id":     nodeAID,
		"tag":         "wg-de-a",
		"protocol":    "wireguard",
		"listen_port": 51820,
		"settings":    map[string]any{"address_cidr": "10.66.66.1/24"},
		"enabled":     true,
	})
	if inbARec.Code != http.StatusCreated {
		t.Fatalf("create inbound A: %d %s", inbARec.Code, inbARec.Body.String())
	}
	var inbAResp struct {
		Inbound models.Inbound `json:"inbound"`
	}
	_ = json.Unmarshal(inbARec.Body.Bytes(), &inbAResp)

	inbBRec := doAuthedJSON(remoteHandler, http.MethodPost, remoteSuperPath+"/api/inbounds", remoteCookies, remoteCSRF, map[string]any{
		"node_id":     nodeBID,
		"tag":         "wg-nl-b",
		"protocol":    "wireguard",
		"listen_port": 51821,
		"settings":    map[string]any{"address_cidr": "10.66.67.1/24"},
		"enabled":     true,
	})
	if inbBRec.Code != http.StatusCreated {
		t.Fatalf("create inbound B: %d %s", inbBRec.Code, inbBRec.Body.String())
	}
	var inbBResp struct {
		Inbound models.Inbound `json:"inbound"`
	}
	_ = json.Unmarshal(inbBRec.Body.Bytes(), &inbBResp)

	createKey := func(name string, perm string, allowedNodes []int64) string {
		rec := doAuthedJSON(remoteHandler, http.MethodPost, remoteSuperPath+"/api/federation-keys", remoteCookies, remoteCSRF, map[string]any{
			"name":             name,
			"permission_level": perm,
			"allowed_node_ids": allowedNodes,
			"enabled":          true,
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("create fed key %s: %d %s", name, rec.Code, rec.Body.String())
		}
		var resp struct {
			RawToken string `json:"raw_token"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if !strings.HasPrefix(resp.RawToken, "mgfed_") {
			t.Fatalf("expected mgfed_ prefix, got %s", resp.RawToken)
		}
		return resp.RawToken
	}

	roToken := createKey("ro-key", models.PermReadOnly, []int64{nodeAID})
	cmToken := createKey("cm-key", models.PermClientManagement, []int64{nodeAID})
	fcToken := createKey("fc-key", models.PermFullControl, []int64{})

	remoteSrv := httptest.NewServer(remoteHandler)
	defer remoteSrv.Close()

	status, body := doFederationRequest(t, remoteSrv.Client(), remoteSrv.URL, roToken, http.MethodGet, "/api/federation/status", nil)
	if status != http.StatusOK {
		t.Fatalf("read-only status: %d %s", status, body)
	}
	var st mixgatefed.StatusResponse
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatalf("decode federation status: %v", err)
	}
	if len(st.Nodes) != 1 || st.Nodes[0].ID != nodeAID {
		t.Fatalf("expected scoped node A only, got %+v", st.Nodes)
	}
	status, body = doFederationRequest(t, remoteSrv.Client(), remoteSrv.URL, roToken, http.MethodGet, "/api/federation/inbounds", nil)
	if status != http.StatusOK {
		t.Fatalf("read-only inbounds: %d %s", status, body)
	}
	var roInbs struct {
		Inbounds []mixgatefed.RemoteInbound `json:"inbounds"`
	}
	if err := json.Unmarshal(body, &roInbs); err != nil {
		t.Fatalf("decode federation inbounds: %v", err)
	}
	if len(roInbs.Inbounds) != 1 || roInbs.Inbounds[0].ID != inbAResp.Inbound.ID {
		t.Fatalf("expected only inbound A visible to scoped key, got %+v", roInbs.Inbounds)
	}
	status, body = doFederationRequest(t, remoteSrv.Client(), remoteSrv.URL, roToken, http.MethodPost, "/api/federation/clients", mixgatefed.CreateClientRequest{
		InboundID:   inbAResp.Inbound.ID,
		EmailOrName: "should-fail-ro",
	})
	if status != http.StatusForbidden {
		t.Fatalf("expected 403 for read_only client creation, got %d %s", status, body)
	}

	status, body = doFederationRequest(t, remoteSrv.Client(), remoteSrv.URL, cmToken, http.MethodPost, "/api/federation/clients", mixgatefed.CreateClientRequest{
		InboundID:   inbBResp.Inbound.ID,
		EmailOrName: "unauth-node-b",
	})
	if status != http.StatusForbidden {
		t.Fatalf("expected 403 for client creation on unauthorized node B, got %d %s", status, body)
	}

	status, body = doFederationRequest(t, remoteSrv.Client(), remoteSrv.URL, cmToken, http.MethodPost, "/api/federation/clients", mixgatefed.CreateClientRequest{
		InboundID:   inbAResp.Inbound.ID,
		EmailOrName: "fed-user-a",
	})
	if status != http.StatusCreated {
		t.Fatalf("client_management CreateClient on node A: %d %s", status, body)
	}
	var created struct {
		Client mixgatefed.RemoteClient `json:"client"`
	}
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("decode created client: %v", err)
	}
	status, body = doFederationRequest(t, remoteSrv.Client(), remoteSrv.URL, cmToken, http.MethodPost, fmt.Sprintf("/api/federation/clients/%d/toggle", created.Client.ID), nil)
	if status != http.StatusOK {
		t.Fatalf("toggle client: %d %s", status, body)
	}
	var toggled struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.Unmarshal(body, &toggled); err != nil || toggled.Enabled {
		t.Fatalf("expected toggle to false, got enabled=%v err=%v", toggled.Enabled, err)
	}
	status, body = doFederationRequest(t, remoteSrv.Client(), remoteSrv.URL, cmToken, http.MethodDelete, fmt.Sprintf("/api/federation/clients/%d", created.Client.ID), nil)
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		t.Fatalf("delete client: %d %s", status, body)
	}
	status, body = doFederationRequest(t, remoteSrv.Client(), remoteSrv.URL, cmToken, http.MethodPost, "/api/federation/inbounds", mixgatefed.CreateInboundRequest{
		NodeID:     nodeAID,
		Tag:        "forbidden-inb",
		Protocol:   "wireguard",
		ListenPort: 51830,
	})
	if status != http.StatusForbidden {
		t.Fatalf("expected 403 for client_management inbound creation, got %d %s", status, body)
	}

	status, body = doFederationRequest(t, remoteSrv.Client(), remoteSrv.URL, fcToken, http.MethodPost, "/api/federation/inbounds", mixgatefed.CreateInboundRequest{
		NodeID:     nodeBID,
		Tag:        "fc-vless-b",
		Protocol:   "vless",
		ListenPort: 4430,
	})
	if status != http.StatusCreated {
		t.Fatalf("full_control CreateInbound: %d %s", status, body)
	}
	var newInbound struct {
		Inbound mixgatefed.RemoteInbound `json:"inbound"`
	}
	if err := json.Unmarshal(body, &newInbound); err != nil {
		t.Fatalf("decode full_control inbound: %v", err)
	}
	status, body = doFederationRequest(t, remoteSrv.Client(), remoteSrv.URL, fcToken, http.MethodPost, "/api/federation/clients", mixgatefed.CreateClientRequest{
		InboundID:   newInbound.Inbound.ID,
		EmailOrName: "fc-user-b",
	})
	if status != http.StatusCreated {
		t.Fatalf("full_control CreateClient: %d %s", status, body)
	}
}

func TestPhase5UnifiedLocalClientExportBlocksLoopbackPanel(t *testing.T) {
	_, masterStore, masterHandler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, masterHandler, superPath, "super", "SuperPass123!")

	mock3xui := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/panel/api/inbounds/get/1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"obj": map[string]any{
					"id":             1,
					"remark":         "DE-Reality",
					"enable":         true,
					"port":           443,
					"protocol":       "vless",
					"settings":       `{"clients":[]}`,
					"streamSettings": `{"network":"tcp","security":"reality"}`,
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/panel/api/clients/add":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/panel/api/clients/links/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"obj":     []string{"vless://aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa@127.0.0.1:443?type=tcp&security=reality#DE-Reality"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mock3xui.Close()

	nodeID, err := masterStore.CreateNode(context.Background(), &models.Node{
		NodeUUID: "master-local-wg-node",
		Name:     "de-wg-01",
		Host:     "203.0.113.10",
		NodeRole: models.NodeRoleMix,
		Status:   "online",
	})
	if err != nil {
		t.Fatalf("create local node: %v", err)
	}

	inbRec := doAuthedJSON(masterHandler, http.MethodPost, superPath+"/api/inbounds", cookies, csrf, map[string]any{
		"node_id":     nodeID,
		"tag":         "wg-kernel-01",
		"protocol":    "wireguard",
		"listen_port": 51820,
		"settings":    map[string]any{"address_cidr": "10.66.66.1/24"},
		"enabled":     true,
	})
	if inbRec.Code != http.StatusCreated {
		t.Fatalf("create local wg inbound: %d %s", inbRec.Code, inbRec.Body.String())
	}
	var inbResp struct {
		Inbound models.Inbound `json:"inbound"`
	}
	_ = json.Unmarshal(inbRec.Body.Bytes(), &inbResp)

	clientRec := doAuthedJSON(masterHandler, http.MethodPost, superPath+"/api/clients", cookies, csrf, map[string]any{
		"inbound_id":          inbResp.Inbound.ID,
		"email_or_name":       "hybrid-user-01",
		"traffic_limit_bytes": 0,
		"max_devices":         1,
		"enabled":             true,
	})
	if clientRec.Code != http.StatusCreated {
		t.Fatalf("create local wg client: %d %s", clientRec.Code, clientRec.Body.String())
	}
	var clientResp struct {
		Client models.Client `json:"client"`
	}
	_ = json.Unmarshal(clientRec.Body.Bytes(), &clientResp)

	panelRec := doAuthedJSON(masterHandler, http.MethodPost, superPath+"/api/node-panels", cookies, csrf, map[string]any{
		"name":             "3x-ui Germany",
		"panel_type":       "3xui",
		"base_url":         mock3xui.URL,
		"public_host":      "de-reality.example.com",
		"auth_mode":        "bearer_token",
		"token":            "secret-bearer",
		"tls_mode":         "skip",
		"permission_level": "client_management",
		"api_generation":   "v3_modern",
		"enabled":          true,
	})
	if panelRec.Code != http.StatusBadRequest {
		t.Fatalf("loopback 3xui panel should be rejected: %d %s", panelRec.Code, panelRec.Body.String())
	}

	expRec := doAuthedJSON(
		masterHandler,
		http.MethodGet,
		fmt.Sprintf("%s/api/clients/%d/export", superPath, clientResp.Client.ID),
		cookies,
		csrf,
		nil,
	)
	if expRec.Code != http.StatusOK {
		t.Fatalf("export unified client: %d %s", expRec.Code, expRec.Body.String())
	}
	var expResp struct {
		Protocol       string                       `json:"protocol"`
		Configs        []exportedConfigItem         `json:"configs"`
		RemoteBindings []models.RemoteClientBinding `json:"remote_bindings"`
	}
	if err := json.Unmarshal(expRec.Body.Bytes(), &expResp); err != nil {
		t.Fatalf("decode export resp: %v", err)
	}
	if len(expResp.Configs) != 1 {
		t.Fatalf("expected local WireGuard config only, got %d", len(expResp.Configs))
	}
	hasWG := false
	for _, cfg := range expResp.Configs {
		if strings.Contains(cfg.Content, "[Interface]") && strings.HasSuffix(cfg.Filename, ".conf") {
			hasWG = true
		}
	}
	if !hasWG || len(expResp.RemoteBindings) != 0 {
		t.Fatalf("expected only a local WG .conf and no remote bindings, got %+v", expResp)
	}
}

func doFederationRequest(t *testing.T, client *http.Client, baseURL, token, method, path string, body any) (int, []byte) {
	t.Helper()
	var requestBody io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal federation request: %v", err)
		}
		requestBody = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, baseURL+path, requestBody)
	if err != nil {
		t.Fatalf("build federation request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("send federation request: %v", err)
	}
	defer resp.Body.Close()
	responseBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read federation response: %v", err)
	}
	return resp.StatusCode, responseBody
}
