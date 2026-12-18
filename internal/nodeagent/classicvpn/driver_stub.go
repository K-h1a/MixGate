//go:build !linux

package classicvpn

import "sync"

type MemoryDriver struct {
	mu       sync.RWMutex
	files    map[string][]byte
	reloaded []string
}

func NewDefaultDriver() Driver {
	return NewMemoryDriver()
}

func NewMemoryDriver() *MemoryDriver {
	return &MemoryDriver{
		files: make(map[string][]byte),
	}
}

func (d *MemoryDriver) ApplyFiles(_ string, files map[string][]byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, v := range files {
		cp := make([]byte, len(v))
		copy(cp, v)
		d.files[k] = cp
	}
	return nil
}

func (d *MemoryDriver) ReloadService(service string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reloaded = append(d.reloaded, service)
	return nil
}

func (d *MemoryDriver) Files() map[string][]byte {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make(map[string][]byte, len(d.files))
	for k, v := range d.files {
		out[k] = v
	}
	return out
}
