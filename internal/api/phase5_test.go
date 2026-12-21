package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

	roClient, err := mixgatefed.NewClient(mixgatefed.Config{
		BaseURL:              remoteSrv.URL,
		FederationKey:        roToken,
		TLSMode:              "verify",
		AllowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatalf("new ro client: %v", err)
	}
	st, err := roClient.GetStatus(ctx)
	if err != nil {
		t.Fatalf("ro GetStatus failed: %v", err)
	}
	if len(st.Nodes) != 1 || st.Nodes[0].ID != nodeAID {
		t.Fatalf("expected scoped node A only, got %+v", st.Nodes)
	}
	roInbs, err := roClient.ListInbounds(ctx)
	if err != nil || len(roInbs) != 1 || roInbs[0].ID != inbAResp.Inbound.ID {
		t.Fatalf("expected only inbound A visible to scoped key, got %+v, err=%v", roInbs, err)
	}
	_, err = roClient.CreateClient(ctx, mixgatefed.CreateClientRequest{
		InboundID:   inbAResp.Inbound.ID,
		EmailOrName: "should-fail-ro",
	})
	var apiErr *mixgatefed.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for read_only client creation, got %v", err)
	}

	cmClient, _ := mixgatefed.NewClient(mixgatefed.Config{
		BaseURL:              remoteSrv.URL,
		FederationKey:        cmToken,
		TLSMode:              "verify",
		AllowLoopbackForTest: true,
	})
	_, err = cmClient.CreateClient(ctx, mixgatefed.CreateClientRequest{
		InboundID:   inbBResp.Inbound.ID,
		EmailOrName: "unauth-node-b",
	})
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for client creation on unauthorized node B, got %v", err)
	}

	createdClient, err := cmClient.CreateClient(ctx, mixgatefed.CreateClientRequest{
		InboundID:   inbAResp.Inbound.ID,
		EmailOrName: "fed-user-a",
	})
	if err != nil || createdClient.ID == 0 {
		t.Fatalf("client_management CreateClient on node A failed: %v", err)
	}
	enabled, err := cmClient.ToggleClient(ctx, createdClient.ID)
	if err != nil || enabled {
		t.Fatalf("expected toggle to false, got enabled=%v err=%v", enabled, err)
	}
	if err := cmClient.DeleteClient(ctx, createdClient.ID); err != nil {
		t.Fatalf("client_management DeleteClient failed: %v", err)
	}
	_, err = cmClient.CreateInbound(ctx, mixgatefed.CreateInboundRequest{
		NodeID:     nodeAID,
		Tag:        "forbidden-inb",
		Protocol:   "wireguard",
		ListenPort: 51830,
	})
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for client_management inbound creation, got %v", err)
	}

	fcClient, _ := mixgatefed.NewClient(mixgatefed.Config{
		BaseURL:              remoteSrv.URL,
		FederationKey:        fcToken,
		TLSMode:              "verify",
		AllowLoopbackForTest: true,
	})
	newInb, err := fcClient.CreateInbound(ctx, mixgatefed.CreateInboundRequest{
		NodeID:     nodeBID,
		Tag:        "fc-vless-b",
		Protocol:   "vless",
		ListenPort: 4430,
	})
	if err != nil || newInb.ID == 0 {
		t.Fatalf("full_control CreateInbound failed: %v", err)
	}
	fcUser, err := fcClient.CreateClient(ctx, mixgatefed.CreateClientRequest{
		InboundID:   newInb.ID,
		EmailOrName: "fc-user-b",
	})
	if err != nil || fcUser.ID == 0 {
		t.Fatalf("full_control CreateClient failed: %v", err)
	}
}

func TestPhase5UnifiedClientExportLocalWireGuardAndRemote3xUI(t *testing.T) {
	masterSrv, masterStore, masterHandler, superPath, _ := setupPhase2Server(t)
	masterSrv.SetAllowLoopbackForTest(true)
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
		"tls_mode":         "verify",
		"permission_level": "client_management",
		"api_generation":   "v3_modern",
		"enabled":          true,
	})
	if panelRec.Code != http.StatusCreated {
		t.Fatalf("create 3xui panel: %d %s", panelRec.Code, panelRec.Body.String())
	}
	var panelResp struct {
		Panel models.NodePanel `json:"panel"`
	}
	_ = json.Unmarshal(panelRec.Body.Bytes(), &panelResp)

	remoteClientRec := doAuthedJSON(
		masterHandler,
		http.MethodPost,
		fmt.Sprintf("%s/api/node-panels/%d/clients", superPath, panelResp.Panel.ID),
		cookies,
		csrf,
		map[string]any{
			"inbound_id":              "1",
			"email":                   "hybrid-user-01-de",
			"traffic_limit_bytes":     10737418240,
			"link_to_local_client_id": clientResp.Client.ID,
		},
	)
	if remoteClientRec.Code != http.StatusCreated {
		t.Fatalf("create linked remote 3xui client: %d %s", remoteClientRec.Code, remoteClientRec.Body.String())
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
	if len(expResp.Configs) < 2 {
		t.Fatalf("expected at least 2 exported configs (local WG + remote 3x-ui), got %d", len(expResp.Configs))
	}
	hasWG := false
	hasRemoteVLESS := false
	for _, cfg := range expResp.Configs {
		if strings.Contains(cfg.Content, "[Interface]") && strings.HasSuffix(cfg.Filename, ".conf") {
			hasWG = true
		}
		if cfg.IsRemote && strings.HasPrefix(cfg.ShareURI, "vless://") && strings.Contains(cfg.ShareURI, "@de-reality.example.com:443") {
			hasRemoteVLESS = true
		}
	}
	if !hasWG || !hasRemoteVLESS {
		t.Fatalf("expected both local WG .conf and rewritten remote vless:// URI, got %+v", expResp.Configs)
	}
	if len(expResp.RemoteBindings) != 1 || expResp.RemoteBindings[0].NodePanelName != "3x-ui Germany" {
		t.Fatalf("expected 1 remote binding for 3x-ui Germany, got %+v", expResp.RemoteBindings)
	}
}
