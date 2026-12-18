package xray

import (
	"encoding/json"
	"testing"

	"mixgate/internal/agenthub"
)

func TestRealityAndTLSEligibility(t *testing.T) {
	allowedReality := [][2]string{
		{"vless", "raw"},
		{"vless", "xhttp"},
		{"vless", "grpc"},
		{"trojan", "raw"},
		{"trojan", "xhttp"},
		{"trojan", "grpc"},
	}
	for _, pair := range allowedReality {
		if !CanEnableReality(pair[0], pair[1]) {
			t.Fatalf("expected Reality allowed for %s + %s", pair[0], pair[1])
		}
	}

	disallowedReality := [][2]string{
		{"vmess", "raw"},
		{"shadowsocks", "raw"},
		{"socks5", "raw"},
		{"http", "raw"},
		{"dokodemo", "raw"},
		{"hysteria2", "raw"},
		{"vless", "ws"},
		{"vless", "httpupgrade"},
		{"vless", "kcp"},
		{"trojan", "ws"},
	}
	for _, pair := range disallowedReality {
		if CanEnableReality(pair[0], pair[1]) {
			t.Fatalf("expected Reality rejected for %s + %s", pair[0], pair[1])
		}
		s := &InboundSettings{
			Stream: StreamSettings{Network: pair[1], Security: "reality"},
		}
		if err := ValidateAndNormalizeInbound(pair[0], s); err == nil {
			t.Fatalf("expected ValidateAndNormalizeInbound error for %s + %s + reality", pair[0], pair[1])
		}
	}

	if CanEnableTLS("vless", "kcp") {
		t.Fatalf("expected TLS disallowed for kcp")
	}
	if !CanEnableTLS("http", "raw") {
		t.Fatalf("expected TLS allowed for http + raw")
	}
}

func TestConflictAutoClearing(t *testing.T) {
	s1 := &InboundSettings{
		Flow: "xtls-rprx-vision",
		Stream: StreamSettings{
			Network:  "raw",
			Security: "reality",
			Raw: RawSettings{
				HeaderType: "http",
				HTTPPath:   "/fake",
				HTTPHost:   "example.com",
			},
			Reality: RealitySettings{
				Dest: "www.microsoft.com:443",
			},
		},
	}
	if err := ValidateAndNormalizeInbound("vless", s1); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if s1.Stream.Raw.HeaderType != "none" || s1.Stream.Raw.HTTPPath != "" {
		t.Fatalf("expected raw header_type reset to none with reality, got %+v", s1.Stream.Raw)
	}
	if s1.Flow != "xtls-rprx-vision" {
		t.Fatalf("expected flow preserved on vless + raw + reality, got %q", s1.Flow)
	}
	if len(s1.Stream.Reality.ServerNames) != 1 || s1.Stream.Reality.ServerNames[0] != "www.microsoft.com" {
		t.Fatalf("expected server_names auto-populated from dest, got %+v", s1.Stream.Reality.ServerNames)
	}

	s2 := &InboundSettings{
		Flow: "xtls-rprx-vision",
		Stream: StreamSettings{
			Network:  "raw",
			Security: "none",
		},
	}
	if err := ValidateAndNormalizeInbound("vless", s2); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if s2.Flow != "" {
		t.Fatalf("expected flow cleared on vless + raw + none, got %q", s2.Flow)
	}

	s3 := &InboundSettings{
		Stream: StreamSettings{
			Network:  "grpc",
			Security: "tls",
			Sockopt:  SockoptSettings{AcceptProxyProtocol: true},
		},
	}
	if err := ValidateAndNormalizeInbound("vless", s3); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if s3.Stream.Sockopt.AcceptProxyProtocol {
		t.Fatalf("expected accept_proxy_protocol cleared on grpc")
	}

	rawSettings, _ := json.Marshal(InboundSettings{
		Flow: "xtls-rprx-vision",
		Stream: StreamSettings{
			Network:  "raw",
			Security: "reality",
			Raw:      RawSettings{HeaderType: "http"},
			Reality:  RealitySettings{Dest: "dl.google.com:443", PrivateKey: "priv", ShortIds: []string{"abcd"}},
		},
	})
	clCfg, _ := json.Marshal(ClientConfig{UUID: "11111111-1111-1111-1111-111111111111", Flow: "xtls-rprx-vision"})
	cfgBytes, _, err := BuildConfig([]agenthub.SyncInbound{
		{
			InboundID: 1, Tag: "vless-rel", Protocol: "vless", Engine: "xray", ListenPort: 443, Enabled: true,
			Settings: rawSettings,
			Clients:  []agenthub.SyncClient{{ClientID: 1, EmailOrName: "u1", Enabled: true, Config: clCfg}},
		},
	}, 10085)
	if err != nil {
		t.Fatalf("BuildConfig failed: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(cfgBytes, &doc); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	inb := doc["inbounds"].([]any)[1].(map[string]any)
	streamSt := inb["streamSettings"].(map[string]any)
	if streamSt["network"] != "tcp" {
		t.Fatalf("expected BuildConfig network=tcp for raw transport, got %v", streamSt["network"])
	}
	rawSt := streamSt["tcpSettings"].(map[string]any)
	hdr := rawSt["header"].(map[string]any)
	if hdr["type"] != "none" {
		t.Fatalf("expected BuildConfig tcp header.type=none under reality, got %v", hdr["type"])
	}
}
