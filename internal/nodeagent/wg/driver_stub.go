//go:build !linux

package wg

import "sync"

type MemoryDriver struct {
	mu    sync.RWMutex
	specs map[string]InterfaceSpec
	obs   map[string][]PeerObservation
}

func NewDefaultDriver() Driver {
	return NewMemoryDriver()
}

func NewMemoryDriver() *MemoryDriver {
	return &MemoryDriver{
		specs: make(map[string]InterfaceSpec),
		obs:   make(map[string][]PeerObservation),
	}
}

func (d *MemoryDriver) ReconcileInterface(spec InterfaceSpec) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.specs[spec.InterfaceName] = spec
	return nil
}

func (d *MemoryDriver) RemoveInterface(name string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.specs, name)
	delete(d.obs, name)
	return nil
}

func (d *MemoryDriver) ListPeers(ifaceName string) ([]PeerObservation, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	list := d.obs[ifaceName]
	out := make([]PeerObservation, len(list))
	copy(out, list)
	return out, nil
}

func (d *MemoryDriver) SetObservations(ifaceName string, list []PeerObservation) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.obs[ifaceName] = list
}

func (d *MemoryDriver) GetSpec(ifaceName string) (InterfaceSpec, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	s, ok := d.specs[ifaceName]
	return s, ok
}
