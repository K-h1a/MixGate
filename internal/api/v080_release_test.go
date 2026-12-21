package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"mixgate/internal/agenthub"
	"mixgate/internal/models"
	"mixgate/internal/pki"
)

func TestV080XrayOnlineSingleSourceOfTruthParity(t *testing.T) {
	srv, store, handler, superPath, _ := setupPhase2Server(t)
	ctx := context.Background()
	ca, err := pki.EnsureCA(ctx, store, "", "127.0.0.1")
	if err != nil {
		t.Fatalf("ensure CA: %v", err)
	}
	hub := agenthub.NewHub(store, ca)
	srv.SetControlPlane(ca, hub)

	nodeID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID: "v080-xray-node", Name: "de-xray", Host: "198.51.100.77", Status: "online", NodeRole: models.NodeRoleMix,
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inbID, err := store.CreateInbound(ctx, &models.Inbound{
		NodeID:       nodeID,
		Tag:          "vless-de",
		Remark:       "🇩🇪 Germany Reality",
		Protocol:     "vless",
		Engine:       "xray",
		ListenPort:   443,
		SettingsJSON: `{"stream":{"network":"raw","security":"reality"}}`,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}

	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")

	createClient := func(name string) int64 {
		rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/clients", cookies, csrf, map[string]any{
			"inbound_id":    inbID,
			"email_or_name": name,
			"max_devices":   10,
			"enabled":       true,
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("create client %s failed (%d): %s", name, rec.Code, rec.Body.String())
		}
		var resp struct {
			Client models.Client `json:"client"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		return resp.Client.ID
	}

	cid1 := createClient("xray-user-1")
	cid2 := createClient("xray-user-2")

	hub.ProcessHeartbeat(ctx, nodeID, agenthub.HeartbeatPayload{
		AgentVersion: "v0.8.0",
		PeerStats: []agenthub.PeerTrafficStat{
			{
				ClientID:          cid1,
				InboundID:         inbID,
				Identifier:        "xray-user-1",
				RxBytes:           4096,
				TxBytes:           1024,
				Online:            true,
				OnlineIPs:         []string{"198.51.100.11", "198.51.100.12"},
				OnlineDeviceCount: 2,
				IsDelta:           true,
			},
			{
				ClientID:          cid2,
				InboundID:         inbID,
				Identifier:        "xray-user-2",
				RxBytes:           2048,
				TxBytes:           512,
				Online:            true,
				OnlineIPs:         nil,
				OnlineDeviceCount: 0,
				IsDelta:           true,
			},
		},
	})

	dashRec := doAuthedJSON(handler, http.MethodGet, superPath+"/api/dashboard/stats", cookies, csrf, nil)
	if dashRec.Code != http.StatusOK {
		t.Fatalf("dashboard stats failed (%d): %s", dashRec.Code, dashRec.Body.String())
	}
	var dash models.DashboardInfo
	_ = json.Unmarshal(dashRec.Body.Bytes(), &dash)

	if dash.OnlineUsers != 2 {
		t.Fatalf("expected KPI OnlineUsers=2, got %d", dash.OnlineUsers)
	}
	if len(dash.LiveMetrics) == 0 || dash.LiveMetrics[len(dash.LiveMetrics)-1].OnlineClients != 2 {
		t.Fatalf("expected chart OnlineClients=2, got %+v", dash.LiveMetrics)
	}
	if len(dash.Nodes) == 0 || dash.Nodes[0].ActiveClients != 2 {
		t.Fatalf("expected Node card ActiveClients=2, got %+v", dash.Nodes)
	}

	listRec := doAuthedJSON(handler, http.MethodGet, superPath+"/api/clients", cookies, csrf, nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list clients failed (%d): %s", listRec.Code, listRec.Body.String())
	}
	var listResp struct {
		Clients []models.Client `json:"clients"`
	}
	_ = json.Unmarshal(listRec.Body.Bytes(), &listResp)
	onlineMap := make(map[int64]models.Client)
	for _, c := range listResp.Clients {
		onlineMap[c.ID] = c
	}
	if !onlineMap[cid1].Online || onlineMap[cid1].OnlineDeviceCount != 2 || len(onlineMap[cid1].OnlineIPs) != 2 {
		t.Fatalf("expected client 1 online with 2 IPs, got %+v", onlineMap[cid1])
	}
	if !onlineMap[cid2].Online || onlineMap[cid2].OnlineDeviceCount != 1 {
		t.Fatalf("expected delta-only client 2 online with fallback OnlineDeviceCount=1, got %+v", onlineMap[cid2])
	}
}

func TestV080InboundQuotaExpiryResetAndRemarkPresets(t *testing.T) {
	srv, store, handler, superPath, _ := setupPhase2Server(t)
	ctx := context.Background()
	ca, _ := pki.EnsureCA(ctx, store, "", "127.0.0.1")
	hub := agenthub.NewHub(store, ca)
	srv.SetControlPlane(ca, hub)

	nodeID, _ := store.CreateNode(ctx, &models.Node{
		NodeUUID: "v080-quota-node", Name: "de-quota", Host: "198.51.100.80", Status: "online", NodeRole: models.NodeRoleMix,
	})
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")

	inbRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", cookies, csrf, map[string]any{
		"node_id":       nodeID,
		"tag":           "de-vless",
		"remark":        "🇩🇪 Germany Reality",
		"protocol":      "vless",
		"listen_port":   443,
		"settings":      map[string]any{"stream": map[string]any{"network": "raw", "security": "reality"}},
		"total_bytes":   1000,
		"traffic_reset": "monthly",
		"enabled":       true,
	})
	if inbRec.Code != http.StatusCreated {
		t.Fatalf("create inbound failed (%d): %s", inbRec.Code, inbRec.Body.String())
	}
	var inbResp struct {
		Inbound models.Inbound `json:"inbound"`
	}
	_ = json.Unmarshal(inbRec.Body.Bytes(), &inbResp)
	inb := inbResp.Inbound
	if inb.Remark != "🇩🇪 Germany Reality" || inb.TotalBytes != 1000 || inb.TrafficReset != "monthly" {
		t.Fatalf("unexpected inbound fields: %+v", inb)
	}

	clRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/clients", cookies, csrf, map[string]any{
		"inbound_id":          inb.ID,
		"email_or_name":       "ali",
		"traffic_limit_bytes": int64(5 * 1024 * 1024 * 1024),
		"enabled":             true,
	})
	if clRec.Code != http.StatusCreated {
		t.Fatalf("create client failed (%d): %s", clRec.Code, clRec.Body.String())
	}
	var clResp struct {
		Client models.Client `json:"client"`
	}
	_ = json.Unmarshal(clRec.Body.Bytes(), &clResp)
	client := clResp.Client

	expTime := time.Now().UTC().Add(12 * 24 * time.Hour)
	client.ExpiryTime = &expTime
	client.TrafficUsedBytes = int64(800 * 1024 * 1024)

	host := &models.InboundHost{Remark: "CDN"}
	cases := []struct {
		model string
		want  string
	}{
		{"i", "🇩🇪 Germany Reality"},
		{"-ie", "🇩🇪 Germany Reality - ali"},
		{"-ei", "ali - 🇩🇪 Germany Reality"},
		{"-io", "🇩🇪 Germany Reality - CDN"},
		{"-iet", "🇩🇪 Germany Reality - ali - 4.2GB"},
		{"|ied", "🇩🇪 Germany Reality | ali | 12d"},
	}
	for _, tc := range cases {
		got := FormatConfigRemark(RemarkSettings{Model: tc.model}, &inb, &client, host)
		if got != tc.want {
			t.Fatalf("FormatConfigRemark(%q) = %q, want %q", tc.model, got, tc.want)
		}
	}

	exportRec := doAuthedJSON(handler, http.MethodGet, superPath+"/api/clients/"+strconv.FormatInt(client.ID, 10)+"/export", cookies, csrf, nil)
	if exportRec.Code != http.StatusOK {
		t.Fatalf("export failed (%d): %s", exportRec.Code, exportRec.Body.String())
	}
	var expResp struct {
		PrimaryURI string `json:"primary_uri"`
	}
	_ = json.Unmarshal(exportRec.Body.Bytes(), &expResp)
	_, frag, ok := strings.Cut(expResp.PrimaryURI, "#")
	if !ok {
		t.Fatalf("missing #fragment in VLESS URI: %s", expResp.PrimaryURI)
	}
	if strings.Contains(frag, "+") {
		t.Fatalf("VLESS #fragment must not encode spaces as '+': %s", frag)
	}
	decodedFrag, err := url.PathUnescape(frag)
	if err != nil || decodedFrag != "🇩🇪 Germany Reality - ali" {
		t.Fatalf("decoded VLESS #fragment = %q (err=%v), want %q", decodedFrag, err, "🇩🇪 Germany Reality - ali")
	}

	vmInb := &models.Inbound{
		ID:           99,
		Tag:          "vmess-de",
		Remark:       "🇩🇪 Germany VMess",
		Protocol:     "vmess",
		Engine:       "xray",
		ListenPort:   8443,
		SettingsJSON: `{"stream":{"network":"ws","security":"none"}}`,
		Enabled:      true,
	}
	vmItems, vmURI, _ := buildClientExportsWithHostsAndRemark(&client, vmInb, "198.51.100.80", "1.1.1.1", nil, RemarkSettings{Model: "-ie"})
	if len(vmItems) == 0 || !strings.HasPrefix(vmURI, "vmess://") {
		t.Fatalf("expected vmess URI, got %q", vmURI)
	}
	rawVM, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(vmURI, "vmess://"))
	if err != nil {
		t.Fatalf("decode vmess base64: %v", err)
	}
	var vmJSON map[string]any
	_ = json.Unmarshal(rawVM, &vmJSON)
	if vmJSON["ps"] != "🇩🇪 Germany VMess - ali" {
		t.Fatalf("expected raw UTF-8 emoji in VMess ps, got %v", vmJSON["ps"])
	}

	stateBefore, err := hub.BuildSyncState(ctx, nodeID)
	if err != nil || len(stateBefore.Inbounds) != 1 || len(stateBefore.Inbounds[0].Clients) != 1 {
		t.Fatalf("expected 1 active synced client before quota exceeded, got %+v", stateBefore)
	}

	_, _, _, _, err = store.ApplyClientInboundDeltaTelemetry(ctx, client.ID, inb.ID, 600, 500, true, []string{"1.2.3.4"}, nil)
	if err != nil {
		t.Fatalf("apply delta telemetry: %v", err)
	}
	reloadedInb, _ := store.GetInboundByID(ctx, inb.ID)
	if reloadedInb.UsedBytes != 1100 || !reloadedInb.IsDepleted() {
		t.Fatalf("expected inbound depleted with 1100 bytes, got %+v", reloadedInb)
	}

	stateDepleted, err := hub.BuildSyncState(ctx, nodeID)
	if err != nil || len(stateDepleted.Inbounds) != 1 || len(stateDepleted.Inbounds[0].Clients) != 0 {
		t.Fatalf("expected 0 synced clients when inbound depleted, got %+v", stateDepleted)
	}

	resetRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds/"+strconv.FormatInt(inb.ID, 10)+"/reset-traffic", cookies, csrf, nil)
	if resetRec.Code != http.StatusOK {
		t.Fatalf("reset inbound traffic failed (%d): %s", resetRec.Code, resetRec.Body.String())
	}
	stateAfterReset, err := hub.BuildSyncState(ctx, nodeID)
	if err != nil || len(stateAfterReset.Inbounds) != 1 || len(stateAfterReset.Inbounds[0].Clients) != 1 {
		t.Fatalf("expected 1 synced client after inbound traffic reset, got %+v", stateAfterReset)
	}
}
