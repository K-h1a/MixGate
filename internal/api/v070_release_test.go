package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"mixgate/internal/agenthub"
	"mixgate/internal/models"
	"mixgate/internal/pki"
)

func TestV070ChronologicalOrderingAndProxyProtocolSync(t *testing.T) {
	srv, store, handler, superPath, _ := setupPhase2Server(t)
	ca, err := pki.EnsureCA(context.Background(), store, "", "127.0.0.1")
	if err != nil {
		t.Fatalf("ensure ca: %v", err)
	}
	hub := agenthub.NewHub(store, ca)
	srv.SetControlPlane(ca, hub)

	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	ctx := context.Background()

	node1ID, _ := store.CreateNode(ctx, &models.Node{
		NodeUUID: "v070-node-1", Name: "node-alpha", Host: "198.51.100.11", NodeRole: models.NodeRoleMix, Status: "online",
	})
	node2ID, _ := store.CreateNode(ctx, &models.Node{
		NodeUUID: "v070-node-2", Name: "node-beta", Host: "198.51.100.12", NodeRole: models.NodeRoleMix, Status: "online",
	})
	iranID, _ := store.CreateNode(ctx, &models.Node{
		NodeUUID: "v070-iran-1", Name: "iran-relay-1", Host: "203.0.113.10", NodeRole: models.NodeRoleMixel, Status: "online",
	})

	nodesRec := doAuthedJSON(handler, http.MethodGet, superPath+"/api/nodes", cookies, csrf, nil)
	if nodesRec.Code != http.StatusOK {
		t.Fatalf("list nodes (%d): %s", nodesRec.Code, nodesRec.Body.String())
	}
	var nodesResp struct {
		Nodes []models.Node `json:"nodes"`
	}
	_ = json.Unmarshal(nodesRec.Body.Bytes(), &nodesResp)
	if len(nodesResp.Nodes) < 3 || nodesResp.Nodes[len(nodesResp.Nodes)-1].ID != iranID {
		t.Fatalf("expected newest node at bottom (ASC), got %+v", nodesResp.Nodes)
	}

	inbRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", cookies, csrf, map[string]any{
		"node_id":     node1ID,
		"tag":         "vless-v070",
		"protocol":    "vless",
		"listen_port": 44310,
		"enabled":     true,
	})
	if inbRec.Code != http.StatusCreated {
		t.Fatalf("create inbound (%d): %s", inbRec.Code, inbRec.Body.String())
	}
	var inbResp struct {
		Inbound models.Inbound `json:"inbound"`
	}
	_ = json.Unmarshal(inbRec.Body.Bytes(), &inbResp)

	c1Rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/clients", cookies, csrf, map[string]any{
		"inbound_id":    inbResp.Inbound.ID,
		"email_or_name": "first-client",
		"max_devices":   2,
		"enabled":       true,
	})
	if c1Rec.Code != http.StatusCreated {
		t.Fatalf("create client 1 (%d): %s", c1Rec.Code, c1Rec.Body.String())
	}
	var c1Resp struct {
		Client models.Client `json:"client"`
	}
	_ = json.Unmarshal(c1Rec.Body.Bytes(), &c1Resp)

	c2Rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/clients", cookies, csrf, map[string]any{
		"inbound_id":    inbResp.Inbound.ID,
		"email_or_name": "second-client",
		"max_devices":   2,
		"enabled":       true,
	})
	if c2Rec.Code != http.StatusCreated {
		t.Fatalf("create client 2 (%d): %s", c2Rec.Code, c2Rec.Body.String())
	}
	var c2Resp struct {
		Client models.Client `json:"client"`
	}
	_ = json.Unmarshal(c2Rec.Body.Bytes(), &c2Resp)

	listClientsRec := doAuthedJSON(handler, http.MethodGet, superPath+"/api/clients", cookies, csrf, nil)
	if listClientsRec.Code != http.StatusOK {
		t.Fatalf("list clients (%d): %s", listClientsRec.Code, listClientsRec.Body.String())
	}
	var clientsResp struct {
		Clients []models.Client `json:"clients"`
	}
	_ = json.Unmarshal(listClientsRec.Body.Bytes(), &clientsResp)
	if len(clientsResp.Clients) < 2 {
		t.Fatalf("expected >= 2 clients, got %d", len(clientsResp.Clients))
	}
	if clientsResp.Clients[0].ID != c1Resp.Client.ID || clientsResp.Clients[1].ID != c2Resp.Client.ID {
		t.Fatalf("expected chronological ASC client order [%d, %d], got [%d, %d]",
			c1Resp.Client.ID, c2Resp.Client.ID, clientsResp.Clients[0].ID, clientsResp.Clients[1].ID)
	}

	t1Rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/tunnels", cookies, csrf, map[string]any{
		"name":                        "tun-first",
		"iran_node_id":                iranID,
		"foreign_node_id":             node1ID,
		"inbound_id":                  inbResp.Inbound.ID,
		"engine":                      "native",
		"mode":                        "tcpmux",
		"listen_port":                 24410,
		"target_port":                 44310,
		"send_proxy_protocol":         true,
		"proxy_protocol_version":      2,
		"sync_inbound_proxy_protocol": true,
	})
	if t1Rec.Code != http.StatusCreated {
		t.Fatalf("create tunnel 1 (%d): %s", t1Rec.Code, t1Rec.Body.String())
	}
	var t1Resp struct {
		Tunnel models.Tunnel `json:"tunnel"`
	}
	_ = json.Unmarshal(t1Rec.Body.Bytes(), &t1Resp)
	if !t1Resp.Tunnel.SendProxyProtocol || t1Resp.Tunnel.ProxyProtocolVersion != 2 {
		t.Fatalf("expected tunnel proxy protocol v2 enabled, got %+v", t1Resp.Tunnel)
	}

	syncedInb, err := store.GetInboundByID(ctx, inbResp.Inbound.ID)
	if err != nil || !syncedInb.AcceptProxyProtocol {
		t.Fatalf("expected linked inbound accept_proxy_protocol=true, got err=%v val=%v", err, syncedInb)
	}

	t2Rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/tunnels", cookies, csrf, map[string]any{
		"name":            "tun-second",
		"iran_node_id":    iranID,
		"foreign_node_id": node2ID,
		"engine":          "native",
		"mode":            "tcpmux",
		"listen_port":     24411,
		"target_port":     44311,
	})
	if t2Rec.Code != http.StatusCreated {
		t.Fatalf("create tunnel 2 (%d): %s", t2Rec.Code, t2Rec.Body.String())
	}
	var t2Resp struct {
		Tunnel models.Tunnel `json:"tunnel"`
	}
	_ = json.Unmarshal(t2Rec.Body.Bytes(), &t2Resp)

	listTunRec := doAuthedJSON(handler, http.MethodGet, superPath+"/api/tunnels", cookies, csrf, nil)
	if listTunRec.Code != http.StatusOK {
		t.Fatalf("list tunnels (%d): %s", listTunRec.Code, listTunRec.Body.String())
	}
	var tunsResp struct {
		Tunnels []models.Tunnel `json:"tunnels"`
	}
	_ = json.Unmarshal(listTunRec.Body.Bytes(), &tunsResp)
	if len(tunsResp.Tunnels) != 2 || tunsResp.Tunnels[0].ID != t1Resp.Tunnel.ID || tunsResp.Tunnels[1].ID != t2Resp.Tunnel.ID {
		t.Fatalf("expected chronological ASC tunnel order [%d, %d], got %+v", t1Resp.Tunnel.ID, t2Resp.Tunnel.ID, tunsResp.Tunnels)
	}

	_ = store.UpdateTunnelRoleTelemetry(ctx, t1Resp.Tunnel.ID, "iran", "down", 0, 100, 0, 0, 0, "dial refused")
	_ = store.UpdateTunnelRoleTelemetry(ctx, t1Resp.Tunnel.ID, "iran", "up", 12.5, 0, 1024, 2048, 2, "stale error")
	tunAfter, _ := store.GetTunnelByID(ctx, t1Resp.Tunnel.ID)
	if tunAfter.Status != "up" || tunAfter.LastError != "" || tunAfter.IranError != "" || tunAfter.ForeignError != "" {
		t.Fatalf("expected stale tunnel errors cleared on up transition, got %+v", tunAfter)
	}

	hub.ProcessHeartbeat(ctx, node1ID, agenthub.HeartbeatPayload{
		AgentVersion: "v0.7.0",
		PeerStats: []agenthub.PeerTrafficStat{
			{
				ClientID:          c1Resp.Client.ID,
				InboundID:         inbResp.Inbound.ID,
				RxBytes:           100,
				TxBytes:           200,
				IsDelta:           true,
				Online:            true,
				OnlineIPs:         []string{"1.1.1.1", "2.2.2.2"},
				OnlineDeviceCount: 2,
			},
		},
	})
	hub.ProcessHeartbeat(ctx, node2ID, agenthub.HeartbeatPayload{
		AgentVersion: "v0.7.0",
		PeerStats: []agenthub.PeerTrafficStat{
			{
				ClientID:          c1Resp.Client.ID,
				InboundID:         inbResp.Inbound.ID,
				RxBytes:           50,
				TxBytes:           50,
				IsDelta:           true,
				Online:            true,
				OnlineIPs:         []string{"3.3.3.3"},
				OnlineDeviceCount: 1,
			},
		},
	})

	getClRec := doAuthedJSON(handler, http.MethodGet, fmt.Sprintf("%s/api/clients/%d", superPath, c1Resp.Client.ID), cookies, csrf, nil)
	if getClRec.Code != http.StatusOK {
		t.Fatalf("get client (%d): %s", getClRec.Code, getClRec.Body.String())
	}
	var getClResp struct {
		Client models.Client `json:"client"`
	}
	_ = json.Unmarshal(getClRec.Body.Bytes(), &getClResp)
	if getClResp.Client.OnlineDeviceCount != 3 {
		t.Fatalf("expected aggregated online_device_count=3 across 2 nodes, got %d (ips=%v)",
			getClResp.Client.OnlineDeviceCount, getClResp.Client.OnlineIPs)
	}
	if len(getClResp.Client.OnlineIPNodes) != 3 {
		t.Fatalf("expected 3 online_ip_nodes entries, got %+v", getClResp.Client.OnlineIPNodes)
	}
	if !getClResp.Client.Throttled {
		t.Fatal("expected client throttled=true when online_device_count (3) > max_devices (2)")
	}

	sslRec := doAuthedJSON(handler, http.MethodGet, superPath+"/api/settings/ssl-status", cookies, csrf, nil)
	if sslRec.Code != http.StatusOK {
		t.Fatalf("get ssl-status (%d): %s", sslRec.Code, sslRec.Body.String())
	}
}
