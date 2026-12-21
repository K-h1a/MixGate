package xray

import (
	"encoding/json"
	"testing"

	"mixgate/internal/agenthub"
)

func TestBuildFullConfigAcceptProxyProtocolSockopt(t *testing.T) {
	inbounds := []agenthub.SyncInbound{
		{
			InboundID:           1,
			Tag:                 "vless-reality-pp",
			Protocol:            "vless",
			Engine:              "xray",
			ListenPort:          443,
			AcceptProxyProtocol: true,
			Enabled:             true,
			Settings:            json.RawMessage(`{"stream":{"network":"raw","security":"reality","reality":{"dest":"www.microsoft.com:443","server_names":["www.microsoft.com"],"private_key":"abc","short_ids":["1234"]}}}`),
		},
		{
			InboundID:           2,
			Tag:                 "vmess-ws-pp",
			Protocol:            "vmess",
			Engine:              "xray",
			ListenPort:          8080,
			AcceptProxyProtocol: true,
			Enabled:             true,
			Settings:            json.RawMessage(`{"stream":{"network":"ws","security":"none","ws":{"path":"/ws"}}}`),
		},
	}

	raw, _, err := BuildFullConfig(inbounds, nil, nil, 10085)
	if err != nil {
		t.Fatalf("BuildFullConfig: %v", err)
	}

	var parsed struct {
		Inbounds []struct {
			Tag            string `json:"tag"`
			StreamSettings struct {
				Sockopt struct {
					AcceptProxyProtocol bool `json:"acceptProxyProtocol"`
				} `json:"sockopt"`
			} `json:"streamSettings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal xray config: %v", err)
	}

	found := 0
	for _, inb := range parsed.Inbounds {
		if inb.Tag == "vless-reality-pp" || inb.Tag == "vmess-ws-pp" {
			found++
			if !inb.StreamSettings.Sockopt.AcceptProxyProtocol {
				t.Fatalf("inbound %s missing sockopt.acceptProxyProtocol=true", inb.Tag)
			}
		}
	}
	if found != 2 {
		t.Fatalf("expected 2 inbounds checked, got %d", found)
	}
}
