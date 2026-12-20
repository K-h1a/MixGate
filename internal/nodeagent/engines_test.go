package nodeagent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"mixgate/internal/agenthub"
	"mixgate/internal/nodeagent/classicvpn"
	"mixgate/internal/nodeagent/mtproto"
	"mixgate/internal/nodeagent/wg"
	"mixgate/internal/nodeagent/xray"
)

type mockWGDriver struct {
	specs map[string]wg.InterfaceSpec
	obs   map[string][]wg.PeerObservation
}

func (m *mockWGDriver) ReconcileInterface(spec wg.InterfaceSpec) error {
	m.specs[spec.InterfaceName] = spec
	return nil
}

func (m *mockWGDriver) RemoveInterface(name string) error {
	delete(m.specs, name)
	return nil
}

func (m *mockWGDriver) ListPeers(ifaceName string) ([]wg.PeerObservation, error) {
	return m.obs[ifaceName], nil
}

type mockClassicDriver struct {
	files    map[string][]byte
	reloaded []string
}

func (m *mockClassicDriver) ApplyFiles(_ string, files map[string][]byte) error {
	for k, v := range files {
		m.files[k] = v
	}
	return nil
}

func (m *mockClassicDriver) ReloadService(svc string) error {
	m.reloaded = append(m.reloaded, svc)
	return nil
}

func TestWGReconcileAndFlappingDetector(t *testing.T) {
	drv := &mockWGDriver{
		specs: make(map[string]wg.InterfaceSpec),
		obs:   make(map[string][]wg.PeerObservation),
	}
	mgr := wg.NewManager(drv)

	inbSettings, _ := json.Marshal(wg.InboundSettings{
		InterfaceName: "wg0",
		PrivateKey:    "priv1",
		PublicKey:     "pub1",
		AddressCIDR:   "10.66.66.1/24",
		MTU:           1420,
		Amnezia:       &wg.AmneziaParams{Jc: 4, Jmin: 40, Jmax: 70, S1: 15, S2: 25, H1: 1, H2: 2, H3: 3, H4: 4},
	})
	clCfg, _ := json.Marshal(wg.ClientConfig{
		Peers: []wg.PeerKeypair{
			{DeviceName: "device-1", PublicKey: "peerPub1", AssignedIP: "10.66.66.2/32"},
			{DeviceName: "device-2", PublicKey: "peerPub2", AssignedIP: "10.66.66.3/32"},
		},
	})

	err := mgr.Reconcile([]agenthub.SyncInbound{
		{
			InboundID:  1,
			Tag:        "awg-main",
			Protocol:   "amneziawg",
			Engine:     "kernel_wg",
			ListenPort: 51820,
			Enabled:    true,
			Settings:   inbSettings,
			Clients: []agenthub.SyncClient{
				{ClientID: 10, AdminID: 1, EmailOrName: "bob", Enabled: true, MaxDevices: 2, Config: clCfg},
			},
		},
	})
	if err != nil {
		t.Fatalf("wg reconcile: %v", err)
	}
	spec, ok := drv.specs["wg0"]
	if !ok || len(spec.Peers) != 1 || spec.Amnezia == nil || spec.Amnezia.Jc != 4 {
		t.Fatalf("unexpected reconciled wg spec: %+v", spec)
	}

	det := wg.NewFlappingDetector(60*time.Second, 3)
	now := time.Now().UTC()
	for _, ip := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
		if _, flap := det.Observe("peerPub1", ip, now); flap {
			t.Fatalf("did not expect flapping at <=3 IPs")
		}
	}
	distinct, flap := det.Observe("peerPub1", "4.4.4.4", now.Add(5*time.Second))
	if !flap || len(distinct) != 4 {
		t.Fatalf("expected flapping detection on 4th distinct IP")
	}
}

func TestXrayConfigGenerationAndFlowRule(t *testing.T) {
	if got := xray.EffectiveFlow("xhttp", "xtls-rprx-vision"); got != "" {
		t.Fatalf("expected flow to auto-clear for xhttp, got %q", got)
	}
	if got := xray.EffectiveFlow("ws", "xtls-rprx-vision"); got != "" {
		t.Fatalf("expected flow to auto-clear for ws, got %q", got)
	}
	if got := xray.EffectiveFlow("raw", "xtls-rprx-vision"); got != "xtls-rprx-vision" {
		t.Fatalf("expected flow preserved for raw/tcp, got %q", got)
	}

	vlessXHTTPSettings, _ := json.Marshal(xray.InboundSettings{
		Decryption: "none",
		Flow:       "xtls-rprx-vision",
		Stream: xray.StreamSettings{
			Network:  "xhttp",
			Security: "reality",
			XHTTP:    xray.XHTTPSettings{Path: "/x", Host: "cdn.example.com", Mode: "auto"},
			Reality: xray.RealitySettings{
				Dest:        "www.microsoft.com:443",
				ServerNames: []string{"www.microsoft.com"},
				PrivateKey:  "priv-key",
				ShortIds:    []string{"aabbccdd"},
			},
			Sockopt: xray.SockoptSettings{TCPFastOpen: true, TCPCongestion: "bbr"},
		},
		Sniffing: xray.SniffingSettings{Enabled: true, DestOverride: []string{"http", "tls", "quic"}},
	})
	vlessTCPSettings, _ := json.Marshal(xray.InboundSettings{
		Decryption: "none",
		Flow:       "xtls-rprx-vision",
		Stream: xray.StreamSettings{
			Network:  "raw",
			Security: "reality",
			Reality: xray.RealitySettings{
				Dest:        "www.microsoft.com:443",
				ServerNames: []string{"www.microsoft.com"},
				PrivateKey:  "priv-key",
				ShortIds:    []string{"11223344"},
			},
		},
	})
	ssSettings, _ := json.Marshal(xray.InboundSettings{
		SSMethod:   "2022-blake3-aes-128-gcm",
		SSPassword: "c2VydmVya2V5MTIzNDU2Nw==",
		SSNetwork:  "tcp,udp",
	})
	hy2Settings, _ := json.Marshal(xray.InboundSettings{
		HysteriaUpMbps:       100,
		HysteriaDownMbps:     200,
		HysteriaObfs:         "salamander",
		HysteriaObfsPassword: "obfs-secret-password",
		HysteriaPortHopping:  "20000-30000",
		Stream: xray.StreamSettings{
			Security: "tls",
			TLS:      xray.TLSSettings{ServerName: "hy2.example.com"},
		},
	})

	vlessClient, _ := json.Marshal(xray.ClientConfig{UUID: "11111111-1111-1111-1111-111111111111", Flow: "xtls-rprx-vision"})
	passClient, _ := json.Marshal(xray.ClientConfig{Password: "Y2xpZW50a2V5MTIzNDU2Nw=="})

	raw, idx, err := xray.BuildConfig([]agenthub.SyncInbound{
		{
			InboundID: 1, Tag: "vless-xhttp", Protocol: "vless", Engine: "xray", ListenPort: 443, Enabled: true,
			Settings: vlessXHTTPSettings,
			Clients:  []agenthub.SyncClient{{ClientID: 1, EmailOrName: "u_xhttp", Enabled: true, Config: vlessClient}},
		},
		{
			InboundID: 2, Tag: "vless-tcp", Protocol: "vless", Engine: "xray", ListenPort: 8443, Enabled: true,
			Settings: vlessTCPSettings,
			Clients:  []agenthub.SyncClient{{ClientID: 2, EmailOrName: "u_tcp", Enabled: true, Config: vlessClient}},
		},
		{
			InboundID: 3, Tag: "ss-2022", Protocol: "shadowsocks", Engine: "xray", ListenPort: 8388, Enabled: true,
			Settings: ssSettings,
			Clients:  []agenthub.SyncClient{{ClientID: 3, EmailOrName: "u_ss", Enabled: true, Config: passClient}},
		},
		{
			InboundID: 4, Tag: "hy2-main", Protocol: "hysteria2", Engine: "xray", ListenPort: 9443, Enabled: true,
			Settings: hy2Settings,
			Clients:  []agenthub.SyncClient{{ClientID: 4, EmailOrName: "u_hy2", Enabled: true, Config: passClient}},
		},
	}, 10085)
	if err != nil {
		t.Fatalf("xray BuildConfig: %v", err)
	}
	if len(idx) != 4 {
		t.Fatalf("expected 4 indexed xray clients, got %d", len(idx))
	}

	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("invalid xray JSON: %v", err)
	}
	inbs := parsed["inbounds"].([]any)
	if len(inbs) != 5 {
		t.Fatalf("expected 5 inbounds (1 api + 4 proxy), got %d", len(inbs))
	}
	xhttpInb := inbs[1].(map[string]any)
	xhttpClients := xhttpInb["settings"].(map[string]any)["clients"].([]any)
	if _, hasFlow := xhttpClients[0].(map[string]any)["flow"]; hasFlow {
		t.Fatalf("expected VLESS flow to be stripped on xhttp transport")
	}
	tcpInb := inbs[2].(map[string]any)
	tcpClients := tcpInb["settings"].(map[string]any)["clients"].([]any)
	if tcpClients[0].(map[string]any)["flow"] != "xtls-rprx-vision" {
		t.Fatalf("expected VLESS flow preserved on raw/tcp transport")
	}
}

func TestMTProtoAdTagAndSecretPair(t *testing.T) {
	bare, full, err := mtproto.GenerateFakeTLSSecretPair("www.google.com")
	if err != nil {
		t.Fatalf("GenerateFakeTLSSecretPair: %v", err)
	}
	if len(bare) != 32 {
		t.Fatalf("expected 32-char bare hex secret, got %d", len(bare))
	}
	if !strings.HasPrefix(full, "ee"+bare) {
		t.Fatalf("expected full secret to start with ee+<bare>, got %s", full)
	}
	if err := mtproto.ValidateFakeTLSSecret(full); err != nil {
		t.Fatalf("ValidateFakeTLSSecret: %v", err)
	}
	if err := mtproto.ValidateAdTag("0123456789abcdef0123456789abcdef"); err != nil {
		t.Fatalf("valid ad_tag rejected: %v", err)
	}
	if err := mtproto.ValidateAdTag("short"); err == nil {
		t.Fatalf("expected invalid ad_tag to fail")
	}
}

func TestClassicVPNConfigGeneration(t *testing.T) {
	drv := &mockClassicDriver{files: make(map[string][]byte)}
	mgr := classicvpn.NewManager(t.TempDir(), drv)

	l2tpSettings, _ := json.Marshal(classicvpn.L2TPSettings{PSK: "superpsk123", SubnetCIDR: "10.77.0.0/24", DNS: "1.1.1.1", MTU: 1400})
	ikeSettings, _ := json.Marshal(classicvpn.IKEv2Settings{ServerID: "vpn.example.com", SubnetCIDR: "10.78.0.0/24", DNS: "1.1.1.1"})
	tlsKey, err := classicvpn.GenerateTLSCryptKey()
	if err != nil {
		t.Fatalf("GenerateTLSCryptKey: %v", err)
	}
	ovpnSettingsObj := classicvpn.OpenVPNSettings{
		Transport:   "udp",
		Cipher:      "AES-256-GCM",
		AuthDigest:  "SHA256",
		SubnetCIDR:  "10.79.0.0/24",
		DNS:         "1.1.1.1",
		TLSCryptKey: tlsKey,
	}
	ovpnSettings, _ := json.Marshal(ovpnSettingsObj)
	clCfg, _ := json.Marshal(classicvpn.ClientConfig{Username: "alice", Password: "secretpassword"})

	err = mgr.Reconcile([]agenthub.SyncInbound{
		{InboundID: 10, Tag: "l2tp", Protocol: "l2tp_ipsec", Engine: "classic_vpn", ListenPort: 1701, Enabled: true, Settings: l2tpSettings, Clients: []agenthub.SyncClient{{ClientID: 1, Enabled: true, Config: clCfg}}},
		{InboundID: 11, Tag: "ikev2", Protocol: "ikev2", Engine: "classic_vpn", ListenPort: 500, Enabled: true, Settings: ikeSettings, Clients: []agenthub.SyncClient{{ClientID: 2, Enabled: true, Config: clCfg}}},
		{InboundID: 12, Tag: "ovpn", Protocol: "openvpn", Engine: "classic_vpn", ListenPort: 1194, Enabled: true, Settings: ovpnSettings, Clients: []agenthub.SyncClient{{ClientID: 3, Enabled: true, Config: clCfg}}},
	})
	if err != nil {
		t.Fatalf("classicvpn Reconcile: %v", err)
	}
	if _, ok := drv.files["l2tp_10_chap.secrets"]; !ok {
		t.Fatalf("expected l2tp chap-secrets file")
	}
	if _, ok := drv.files["ikev2_11_swanctl.conf"]; !ok {
		t.Fatalf("expected ikev2 swanctl.conf file")
	}
	if _, ok := drv.files["openvpn_12.conf"]; !ok {
		t.Fatalf("expected openvpn.conf file")
	}

	ovpnProfile := classicvpn.BuildOpenVPNClientProfile("203.0.113.10", 1194, ovpnSettingsObj, classicvpn.ClientConfig{Username: "alice", Password: "secretpassword"})
	if !strings.Contains(ovpnProfile, "remote 203.0.113.10 1194") || !strings.Contains(ovpnProfile, "<tls-crypt>") {
		t.Fatalf("invalid .ovpn client profile generated")
	}
}
