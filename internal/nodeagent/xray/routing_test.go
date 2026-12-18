package xray

import (
	"encoding/json"
	"testing"

	"mixgate/internal/agenthub"
)

type parsedXrayConfig struct {
	Inbounds  []map[string]any `json:"inbounds"`
	Outbounds []map[string]any `json:"outbounds"`
	Routing   struct {
		Rules []map[string]any `json:"rules"`
	} `json:"routing"`
}

func TestStrictOutboundIsolationAndUnusedOutbounds(t *testing.T) {
	inbounds := []agenthub.SyncInbound{
		{
			InboundID:  1,
			Tag:        "in_a",
			Protocol:   "vless",
			Engine:     "xray",
			ListenPort: 443,
			Enabled:    true,
			Settings:   json.RawMessage(`{"decryption":"none"}`),
		},
		{
			InboundID:  2,
			Tag:        "in_b",
			Protocol:   "vmess",
			Engine:     "xray",
			ListenPort: 8443,
			Enabled:    true,
			Settings:   json.RawMessage(`{}`),
		},
	}

	outbounds := []agenthub.SyncOutbound{
		{
			OutboundID: 10,
			Tag:        "unused-warp",
			Protocol:   "warp",
			Enabled:    true,
			Settings:   json.RawMessage(`{"secretKey":"SECRET10","reserved":[1,2,3]}`),
		},
	}

	raw, _, err := BuildFullConfig(inbounds, outbounds, nil, 10085)
	if err != nil {
		t.Fatalf("build full config: %v", err)
	}

	var cfg parsedXrayConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("unmarshal xray config: %v", err)
	}

	if len(cfg.Outbounds) != 3 {
		t.Fatalf("expected 3 outbounds (direct, block, out_10), got %d", len(cfg.Outbounds))
	}
	if cfg.Outbounds[0]["tag"] != "direct" || cfg.Outbounds[0]["protocol"] != "freedom" {
		t.Fatalf("outbounds[0] must be direct/freedom, got %+v", cfg.Outbounds[0])
	}
	if cfg.Outbounds[1]["tag"] != "block" || cfg.Outbounds[1]["protocol"] != "blackhole" {
		t.Fatalf("outbounds[1] must be block/blackhole, got %+v", cfg.Outbounds[1])
	}
	if cfg.Outbounds[2]["tag"] != "out_10" || cfg.Outbounds[2]["protocol"] != "wireguard" {
		t.Fatalf("outbounds[2] must be out_10/wireguard, got %+v", cfg.Outbounds[2])
	}

	if len(cfg.Routing.Rules) != 1 || cfg.Routing.Rules[0]["outboundTag"] != "api" {
		t.Fatalf("expected ONLY api routing rule when no routing rules are bound, got %+v", cfg.Routing.Rules)
	}
}

func TestPerInboundRoutingIsolationWhitelistBlacklistAndWARP(t *testing.T) {
	inbounds := []agenthub.SyncInbound{
		{
			InboundID:  1,
			Tag:        "in_a",
			Protocol:   "vless",
			Engine:     "xray",
			ListenPort: 443,
			Enabled:    true,
			Settings:   json.RawMessage(`{"decryption":"none"}`),
		},
		{
			InboundID:  2,
			Tag:        "in_b",
			Protocol:   "vless",
			Engine:     "xray",
			ListenPort: 8443,
			Enabled:    true,
			Settings:   json.RawMessage(`{"decryption":"none"}`),
		},
		{
			InboundID:  3,
			Tag:        "wg_main",
			Protocol:   "wireguard",
			Engine:     "kernel_wg",
			ListenPort: 51820,
			Enabled:    true,
			Settings:   json.RawMessage(`{"interface_name":"wg0","address_cidr":"10.66.0.1/24"}`),
		},
	}

	outID := int64(20)
	warpID := int64(21)
	outbounds := []agenthub.SyncOutbound{
		{
			OutboundID: outID,
			Tag:        "vless-upstream",
			Protocol:   "vless",
			Enabled:    true,
			Settings:   json.RawMessage(`{"address":"up.example.com","port":443,"uuid":"11111111-2222-3333-4444-555555555555","encryption":"none","transport":"raw","security":"none"}`),
		},
		{
			OutboundID: warpID,
			Tag:        "cf-warp",
			Protocol:   "warp",
			Enabled:    true,
			Settings:   json.RawMessage(`{"secretKey":"WARPKEY","reserved":[9,8,7]}`),
		},
	}

	rules := []agenthub.SyncRoutingRule{
		{
			RuleID:          1,
			InboundID:       1,
			InboundTag:      "in_a",
			InboundEngine:   "xray",
			OutboundID:      &outID,
			UseWARP:         true,
			WARPOutboundID:  &warpID,
			WARPMode:        "domains_only",
			WARPDomains:     []string{"openai.com", "claude.ai"},
			IPBlacklist:     []string{"203.0.113.0/24"},
			IPWhitelist:     []string{"1.1.1.1/32"},
			WhitelistMode:   "direct_bypass",
			BlockPrivateIPs: true,
			Enabled:         true,
		},
		{
			RuleID:          2,
			InboundID:       3,
			InboundTag:      "wg_main",
			InboundEngine:   "kernel_wg",
			OutboundID:      &outID,
			IPWhitelist:     []string{"8.8.8.8/32"},
			WhitelistMode:   "strict_allow_only",
			BlockPrivateIPs: false,
			Enabled:         true,
		},
	}

	raw, _, err := BuildFullConfig(inbounds, outbounds, rules, 10085)
	if err != nil {
		t.Fatalf("build full config: %v", err)
	}

	var cfg parsedXrayConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("unmarshal xray config: %v", err)
	}

	foundWGBridge := false
	for _, inb := range cfg.Inbounds {
		if inb["tag"] == "in_wg_bridge_3" {
			foundWGBridge = true
			if inb["listen"] != "127.0.0.1" || inb["protocol"] != "dokodemo-door" {
				t.Fatalf("unexpected wg bridge inbound: %+v", inb)
			}
		}
	}
	if !foundWGBridge {
		t.Fatalf("expected loopback dokodemo-door TPROXY bridge inbound for routed kernel_wg inbound")
	}

	inARules := make([]map[string]any, 0)
	wgBridgeRules := make([]map[string]any, 0)
	for _, r := range cfg.Routing.Rules {
		tags, _ := r["inboundTag"].([]any)
		if len(tags) != 1 {
			t.Fatalf("every rule must strictly scope a single inboundTag, got %+v", r)
		}
		tagStr, _ := tags[0].(string)
		if tagStr == "in_b" {
			t.Fatalf("inbound in_b must have ZERO routing rules, leaked rule: %+v", r)
		}
		if tagStr == "in_a" {
			inARules = append(inARules, r)
		}
		if tagStr == "in_wg_bridge_3" {
			wgBridgeRules = append(wgBridgeRules, r)
		}
	}

	if len(inARules) != 5 {
		t.Fatalf("expected 5 deterministic rules for in_a (private, blacklist, whitelist direct_bypass, warp domains_only, outbound), got %d: %+v", len(inARules), inARules)
	}
	if inARules[0]["outboundTag"] != "block" {
		t.Fatalf("rule 0 must block private IPs, got %+v", inARules[0])
	}
	if inARules[1]["outboundTag"] != "block" {
		t.Fatalf("rule 1 must block ip_blacklist, got %+v", inARules[1])
	}
	if inARules[2]["outboundTag"] != "direct" {
		t.Fatalf("rule 2 must direct_bypass ip_whitelist, got %+v", inARules[2])
	}
	if inARules[3]["outboundTag"] != "out_21" {
		t.Fatalf("rule 3 must route warp domains to out_21, got %+v", inARules[3])
	}
	if inARules[4]["outboundTag"] != "out_20" {
		t.Fatalf("rule 4 must route remaining traffic to out_20, got %+v", inARules[4])
	}

	if len(wgBridgeRules) != 2 {
		t.Fatalf("expected 2 strict_allow_only rules for wg bridge (allow whitelist -> out_20, catch-all -> block), got %d: %+v", len(wgBridgeRules), wgBridgeRules)
	}
	if wgBridgeRules[0]["outboundTag"] != "out_20" || wgBridgeRules[1]["outboundTag"] != "block" {
		t.Fatalf("unexpected strict_allow_only rule sequence: %+v", wgBridgeRules)
	}
}
