package wg

import (
	"encoding/json"
	"testing"
	"time"

	"mixgate/internal/agenthub"
)

type mockWGDriver struct {
	peers []PeerObservation
}

func (m *mockWGDriver) ReconcileInterface(spec InterfaceSpec) error { return nil }
func (m *mockWGDriver) RemoveInterface(name string) error           { return nil }
func (m *mockWGDriver) ListPeers(ifaceName string) ([]PeerObservation, error) {
	return m.peers, nil
}

func TestWGDeltaAccountingAndCounterResetProtection(t *testing.T) {
	drv := &mockWGDriver{}
	mgr := NewManager(drv)

	inbSettings, _ := json.Marshal(InboundSettings{
		InterfaceName: "wg0",
		PrivateKey:    "priv",
		PublicKey:     "pub",
		AddressCIDR:   "10.66.66.1/24",
		MTU:           1420,
	})
	clientCfg, _ := json.Marshal(ClientConfig{
		PublicKey:  "peer-pub-1",
		AssignedIP: "10.66.66.2/32",
	})

	err := mgr.Reconcile([]agenthub.SyncInbound{
		{
			InboundID:  5,
			Tag:        "wg-main",
			Protocol:   "wireguard",
			Engine:     "kernel_wg",
			ListenPort: 51820,
			Enabled:    true,
			Settings:   inbSettings,
			Clients: []agenthub.SyncClient{
				{ClientID: 101, EmailOrName: "bob", Enabled: true, Config: clientCfg},
			},
		},
	})
	if err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}

	now := time.Now().UTC()
	drv.peers = []PeerObservation{
		{PublicKey: "peer-pub-1", RxBytes: 1000, TxBytes: 400, LastHandshake: now, EndpointIP: "203.0.113.5"},
	}
	stats1, _ := mgr.CollectStats()
	if len(stats1) != 1 || !stats1[0].IsDelta || stats1[0].RxBytes != 1000 || stats1[0].TxBytes != 400 || !stats1[0].Online {
		t.Fatalf("poll 1 unexpected: %+v", stats1)
	}

	drv.peers = []PeerObservation{
		{PublicKey: "peer-pub-1", RxBytes: 2500, TxBytes: 900, LastHandshake: now, EndpointIP: "203.0.113.5"},
	}
	stats2, _ := mgr.CollectStats()
	if len(stats2) != 1 || stats2[0].RxBytes != 1500 || stats2[0].TxBytes != 500 {
		t.Fatalf("poll 2 expected delta 1500/500, got %+v", stats2)
	}

	drv.peers = []PeerObservation{
		{PublicKey: "peer-pub-1", RxBytes: 2500, TxBytes: 900, LastHandshake: now, EndpointIP: "203.0.113.5"},
	}
	stats3, _ := mgr.CollectStats()
	if len(stats3) != 1 || stats3[0].RxBytes != 0 || stats3[0].TxBytes != 0 {
		t.Fatalf("poll 3 expected zero delta on unchanged counters, got %+v", stats3)
	}

	drv.peers = []PeerObservation{
		{PublicKey: "peer-pub-1", RxBytes: 300, TxBytes: 120, LastHandshake: now.Add(-5 * time.Minute), EndpointIP: "203.0.113.5"},
	}
	stats4, _ := mgr.CollectStats()
	if len(stats4) != 1 || stats4[0].RxBytes != 300 || stats4[0].TxBytes != 120 || stats4[0].Online {
		t.Fatalf("poll 4 after counter reset expected 300/120 and offline, got %+v", stats4)
	}
}
