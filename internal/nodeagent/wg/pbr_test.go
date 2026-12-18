package wg

import (
	"encoding/json"
	"testing"

	"mixgate/internal/agenthub"
)

type stubWGDriver struct {
	specs map[string]InterfaceSpec
}

func (s *stubWGDriver) ReconcileInterface(spec InterfaceSpec) error {
	if s.specs == nil {
		s.specs = make(map[string]InterfaceSpec)
	}
	s.specs[spec.InterfaceName] = spec
	return nil
}

func (s *stubWGDriver) RemoveInterface(name string) error {
	delete(s.specs, name)
	return nil
}

func (s *stubWGDriver) ListPeers(ifaceName string) ([]PeerObservation, error) {
	return nil, nil
}

func TestKernelWGPBRBridgeLifecycle(t *testing.T) {
	wgDriver := &stubWGDriver{}
	pbrDriver := NewMemoryPBRDriver()

	mgr := NewManager(wgDriver)
	mgr.SetPBRDriver(pbrDriver)

	inbounds := []agenthub.SyncInbound{
		{
			InboundID:  7,
			Tag:        "wg-direct",
			Protocol:   "wireguard",
			Engine:     "kernel_wg",
			ListenPort: 51820,
			Enabled:    true,
			Settings:   json.RawMessage(`{"interface_name":"wg7","private_key":"priv7","address_cidr":"10.66.7.1/24","mtu":1420}`),
		},
		{
			InboundID:  8,
			Tag:        "wg-routed",
			Protocol:   "wireguard",
			Engine:     "kernel_wg",
			ListenPort: 51821,
			Enabled:    true,
			Settings:   json.RawMessage(`{"interface_name":"wg8","private_key":"priv8","address_cidr":"10.66.8.1/24","mtu":1420}`),
		},
	}

	if err := mgr.Reconcile(inbounds); err != nil {
		t.Fatalf("reconcile wg interfaces: %v", err)
	}

	if err := mgr.ReconcilePBR(inbounds, nil); err != nil {
		t.Fatalf("reconcile pbr with no rules: %v", err)
	}
	if len(pbrDriver.ActiveBridges()) != 0 {
		t.Fatalf("expected 0 PBR bridges when no routing rules exist, got %d", len(pbrDriver.ActiveBridges()))
	}

	outID := int64(42)
	rules := []agenthub.SyncRoutingRule{
		{
			RuleID:        100,
			InboundID:     8,
			InboundTag:    "wg-routed",
			InboundEngine: "kernel_wg",
			OutboundID:    &outID,
			Enabled:       true,
		},
	}
	if err := mgr.ReconcilePBR(inbounds, rules); err != nil {
		t.Fatalf("reconcile pbr with active rule: %v", err)
	}

	if _, hasDirect := pbrDriver.GetBridge(7); hasDirect {
		t.Fatalf("direct kernel_wg inbound 7 must NOT have a PBR bridge")
	}
	bridge, ok := pbrDriver.GetBridge(8)
	if !ok {
		t.Fatalf("expected active PBR bridge for routed kernel_wg inbound 8")
	}
	if bridge.SubnetCIDR != "10.66.8.0/24" || bridge.TableID != PBRTableID(8) || bridge.TProxyPort != PBRTProxyPort(8) {
		t.Fatalf("unexpected PBR bridge spec: %+v", bridge)
	}

	rules[0].Enabled = false
	if err := mgr.ReconcilePBR(inbounds, rules); err != nil {
		t.Fatalf("reconcile pbr after disabling rule: %v", err)
	}
	if len(pbrDriver.ActiveBridges()) != 0 {
		t.Fatalf("expected PBR bridge automatic teardown when rule disabled, got %+v", pbrDriver.ActiveBridges())
	}

	rules[0].Enabled = true
	_ = mgr.ReconcilePBR(inbounds, rules)
	if len(pbrDriver.ActiveBridges()) != 1 {
		t.Fatalf("expected PBR bridge re-activated")
	}

	if err := mgr.ReconcilePBR(inbounds, nil); err != nil {
		t.Fatalf("reconcile pbr after deleting rule: %v", err)
	}
	if len(pbrDriver.ActiveBridges()) != 0 {
		t.Fatalf("expected PBR bridge automatic teardown when rule deleted, got %+v", pbrDriver.ActiveBridges())
	}
}
