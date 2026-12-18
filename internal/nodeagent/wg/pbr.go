package wg

import (
	"fmt"
	"net"
	"sync"

	"mixgate/internal/agenthub"
)

type PBRBridgeSpec struct {
	InboundID     int64
	InterfaceName string
	SubnetCIDR    string
	TableID       int
	TProxyPort    int
}

type PBRDriver interface {
	ApplyBridge(spec PBRBridgeSpec) error
	RemoveBridge(spec PBRBridgeSpec) error
}

type MemoryPBRDriver struct {
	mu      sync.RWMutex
	bridges map[int64]PBRBridgeSpec
}

func NewMemoryPBRDriver() *MemoryPBRDriver {
	return &MemoryPBRDriver{
		bridges: make(map[int64]PBRBridgeSpec),
	}
}

func (d *MemoryPBRDriver) ApplyBridge(spec PBRBridgeSpec) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.bridges[spec.InboundID] = spec
	return nil
}

func (d *MemoryPBRDriver) RemoveBridge(spec PBRBridgeSpec) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.bridges, spec.InboundID)
	return nil
}

func (d *MemoryPBRDriver) GetBridge(inboundID int64) (PBRBridgeSpec, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	s, ok := d.bridges[inboundID]
	return s, ok
}

func (d *MemoryPBRDriver) ActiveBridges() []PBRBridgeSpec {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]PBRBridgeSpec, 0, len(d.bridges))
	for _, s := range d.bridges {
		out = append(out, s)
	}
	return out
}

func PBRTableID(inboundID int64) int {
	slot := int(inboundID % 1000)
	if slot < 0 {
		slot = -slot
	}
	return 200 + slot
}

func PBRTProxyPort(inboundID int64) int {
	return 42000 + int(inboundID%15000)
}

func normalizeSubnetCIDR(addrCIDR string) (string, error) {
	_, ipNet, err := net.ParseCIDR(addrCIDR)
	if err != nil {
		return "", fmt.Errorf("parse wg subnet cidr %q: %w", addrCIDR, err)
	}
	return ipNet.String(), nil
}

func (m *Manager) SetPBRDriver(driver PBRDriver) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if driver == nil {
		driver = NewDefaultPBRDriver()
	}
	m.pbrDriver = driver
}

func (m *Manager) ReconcilePBR(inbounds []agenthub.SyncInbound, rules []agenthub.SyncRoutingRule) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.pbrDriver == nil {
		m.pbrDriver = NewDefaultPBRDriver()
	}

	activeRulesByInbound := make(map[int64]agenthub.SyncRoutingRule)
	for _, r := range rules {
		if r.Enabled {
			activeRulesByInbound[r.InboundID] = r
		}
	}

	desired := make(map[int64]PBRBridgeSpec)
	for _, spec := range m.active {
		if _, hasRule := activeRulesByInbound[spec.InboundID]; !hasRule {
			continue
		}
		subnet, err := normalizeSubnetCIDR(spec.AddressCIDR)
		if err != nil {
			continue
		}
		desired[spec.InboundID] = PBRBridgeSpec{
			InboundID:     spec.InboundID,
			InterfaceName: spec.InterfaceName,
			SubnetCIDR:    subnet,
			TableID:       PBRTableID(spec.InboundID),
			TProxyPort:    PBRTProxyPort(spec.InboundID),
		}
	}

	var firstErr error
	for inboundID, prev := range m.activePBR {
		if _, keep := desired[inboundID]; !keep {
			if err := m.pbrDriver.RemoveBridge(prev); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}

	for _, spec := range desired {
		if err := m.pbrDriver.ApplyBridge(spec); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	m.activePBR = desired
	return firstErr
}
