package xray

import (
	"encoding/json"
	"testing"
	"time"

	"mixgate/internal/agenthub"
)

func TestBuildConfigIncludesStatsPolicyAndClientLevelZero(t *testing.T) {
	inbounds := []agenthub.SyncInbound{
		{
			InboundID:  1,
			Tag:        "vless-reality",
			Protocol:   "vless",
			Engine:     "xray",
			ListenPort: 443,
			Enabled:    true,
			Settings:   json.RawMessage(`{"stream":{"network":"raw","security":"reality"}}`),
			Clients: []agenthub.SyncClient{
				{ClientID: 10, EmailOrName: "alice@example.com", Enabled: true, Config: json.RawMessage(`{"uuid":"11111111-1111-1111-1111-111111111111"}`)},
			},
		},
		{
			InboundID:  2,
			Tag:        "vmess-ws",
			Protocol:   "vmess",
			Engine:     "xray",
			ListenPort: 8443,
			Enabled:    true,
			Settings:   json.RawMessage(`{"stream":{"network":"ws","security":"none"}}`),
			Clients: []agenthub.SyncClient{
				{ClientID: 11, EmailOrName: "bob@example.com", Enabled: true, Config: json.RawMessage(`{"uuid":"22222222-2222-2222-2222-222222222222"}`)},
			},
		},
		{
			InboundID:  3,
			Tag:        "trojan-tls",
			Protocol:   "trojan",
			Engine:     "xray",
			ListenPort: 2053,
			Enabled:    true,
			Settings:   json.RawMessage(`{"stream":{"network":"raw","security":"tls"}}`),
			Clients: []agenthub.SyncClient{
				{ClientID: 12, EmailOrName: "carol@example.com", Enabled: true, Config: json.RawMessage(`{"password":"secret-password"}`)},
			},
		},
	}

	raw, idx, err := BuildConfig(inbounds, 10085)
	if err != nil {
		t.Fatalf("BuildConfig failed: %v", err)
	}
	if len(idx) != 3 {
		t.Fatalf("expected 3 indexed clients, got %d", len(idx))
	}

	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal xray config: %v", err)
	}
	if _, ok := doc["stats"]; !ok {
		t.Fatalf("expected stats block in xray config")
	}

	policy := doc["policy"].(map[string]any)
	levels := policy["levels"].(map[string]any)
	lvl0 := levels["0"].(map[string]any)
	if lvl0["statsUserOnline"] != true || lvl0["statsUserUplink"] != true || lvl0["statsUserDownlink"] != true {
		t.Fatalf("expected level 0 user stats enabled, got %+v", lvl0)
	}
	sys := policy["system"].(map[string]any)
	if sys["statsInboundUplink"] != true || sys["statsInboundDownlink"] != true || sys["statsOutboundUplink"] != true || sys["statsOutboundDownlink"] != true {
		t.Fatalf("expected full system stats policy enabled, got %+v", sys)
	}

	rawInbounds := doc["inbounds"].([]any)
	checkedClients := 0
	for _, item := range rawInbounds {
		m := item.(map[string]any)
		if m["tag"] == "api" {
			continue
		}
		settings := m["settings"].(map[string]any)
		clients := settings["clients"].([]any)
		for _, cl := range clients {
			cm := cl.(map[string]any)
			if lvl, ok := cm["level"].(float64); !ok || lvl != 0 {
				t.Fatalf("expected level:0 on client %+v", cm)
			}
			checkedClients++
		}
	}
	if checkedClients != 3 {
		t.Fatalf("expected 3 clients checked, got %d", checkedClients)
	}
}

func TestParseOnlineIPListStaleFilterAndAllOnlineUsers(t *testing.T) {
	now := time.Unix(1700000200, 0).UTC()
	ipPayload := []byte(`{"name":"user>>>alice>>>online","ips":{"1.1.1.1":1700000180,"2.2.2.2":1700000050,"3.3.3.3":1700000195}}`)
	ips := ParseOnlineIPListJSONAt(ipPayload, now)
	if len(ips) != 2 || ips[0] != "1.1.1.1" || ips[1] != "3.3.3.3" {
		t.Fatalf("expected stale IP 2.2.2.2 filtered out, got %v", ips)
	}

	allUsersRaw := []byte(`{"users":["user>>>alice>>>online","bob"]}`)
	users := ParseAllOnlineUsersJSON(allUsersRaw)
	if !users["alice"] || !users["bob"] {
		t.Fatalf("unexpected parsed online users: %+v", users)
	}
}
