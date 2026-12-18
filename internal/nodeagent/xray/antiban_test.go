package xray

import (
	"encoding/json"
	"testing"

	"mixgate/internal/agenthub"
)

func TestAntiBanRoutingRulesAndStealthEngineAlias(t *testing.T) {
	if ValidateEngineAlias("") != "mg-engine" {
		t.Fatalf("empty alias must default to mg-engine")
	}
	if ValidateEngineAlias("mg-core-01") != "mg-core-01" {
		t.Fatalf("valid alias must be preserved")
	}
	if IsValidEngineAlias("../xray") || IsValidEngineAlias("bad;cmd") || IsValidEngineAlias("has space") {
		t.Fatalf("invalid aliases must be rejected")
	}
	if StealthBinaryPath("mg-engine") != "/usr/local/lib/mixgate/mg-engine" {
		t.Fatalf("unexpected stealth binary path: %s", StealthBinaryPath("mg-engine"))
	}

	inbounds := []agenthub.SyncInbound{
		{
			InboundID:  1,
			Tag:        "vless-main",
			Protocol:   "vless",
			Engine:     "xray",
			ListenPort: 443,
			Enabled:    true,
			Settings:   json.RawMessage(`{"decryption":"none"}`),
		},
	}
	outID := int64(5)
	outbounds := []agenthub.SyncOutbound{
		{
			OutboundID: outID,
			Tag:        "cf-warp",
			Protocol:   "warp",
			Enabled:    true,
			Settings:   json.RawMessage(`{"secretKey":"SECRET"}`),
		},
	}
	rules := []agenthub.SyncRoutingRule{
		{
			RuleID:        1,
			InboundID:     1,
			InboundTag:    "vless-main",
			InboundEngine: "xray",
			OutboundID:    &outID,
			Enabled:       true,
		},
	}

	policy := &agenthub.AntiBanPolicy{
		BlockPrivate:    true,
		BlockBitTorrent: true,
		BlockAbusePorts: true,
	}

	raw, _, err := BuildFullConfigWithPolicy(inbounds, outbounds, rules, 10085, policy)
	if err != nil {
		t.Fatalf("BuildFullConfigWithPolicy: %v", err)
	}

	var cfg parsedXrayConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if len(cfg.Routing.Rules) < 5 {
		t.Fatalf("expected api + 3 anti-ban + 1 user rule, got %d: %+v", len(cfg.Routing.Rules), cfg.Routing.Rules)
	}

	if cfg.Routing.Rules[0]["outboundTag"] != "api" {
		t.Fatalf("rule 0 must be api, got %+v", cfg.Routing.Rules[0])
	}

	privRule := cfg.Routing.Rules[1]
	if privRule["outboundTag"] != "block" {
		t.Fatalf("rule 1 must block private IPs, got %+v", privRule)
	}
	ips, _ := privRule["ip"].([]any)
	foundPrivate := false
	foundCGNAT := false
	for _, ip := range ips {
		if ip == "geoip:private" {
			foundPrivate = true
		}
		if ip == "100.64.0.0/10" {
			foundCGNAT = true
		}
	}
	if !foundPrivate || !foundCGNAT {
		t.Fatalf("private anti-ban rule missing geoip:private or CGNAT 100.64.0.0/10: %+v", ips)
	}

	btRule := cfg.Routing.Rules[2]
	protos, _ := btRule["protocol"].([]any)
	if btRule["outboundTag"] != "block" || len(protos) != 1 || protos[0] != "bittorrent" {
		t.Fatalf("rule 2 must block bittorrent, got %+v", btRule)
	}

	portRule := cfg.Routing.Rules[3]
	if portRule["outboundTag"] != "block" || portRule["port"] != "25,465,587,2525,3544" {
		t.Fatalf("rule 3 must block abuse ports 25,465,587,2525,3544, got %+v", portRule)
	}

	userRule := cfg.Routing.Rules[4]
	if userRule["outboundTag"] != "out_5" {
		t.Fatalf("rule 4 must be user outbound rule after anti-ban rules, got %+v", userRule)
	}
}
