package tunnelengine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mixgate/internal/agenthub"
)

type LinkTestResult struct {
	Reachable      bool    `json:"reachable"`
	TargetPortOpen bool    `json:"target_port_open"`
	LatencyMs      float64 `json:"latency_ms"`
	JitterMs       float64 `json:"jitter_ms"`
	PacketLoss     float64 `json:"packet_loss"`
	Error          string  `json:"error,omitempty"`
	Detail         string  `json:"detail,omitempty"`
}

type tunnelRunner interface {
	Stop()
	Probe(ctx context.Context, count int, timeout time.Duration) (latencyMs float64, jitterMs float64, packetLoss float64, err error)
	TestLink(ctx context.Context, timeout time.Duration) LinkTestResult
}

type tunnelRuntimeStats struct {
	rxBytes atomic.Int64
	txBytes atomic.Int64

	mu          sync.RWMutex
	status      string
	latencyMs   float64
	jitterMs    float64
	packetLoss  float64
	lastError   string
	lastChecked time.Time
}

func newTunnelRuntimeStats() *tunnelRuntimeStats {
	return &tunnelRuntimeStats{
		status: "pending",
	}
}

func (s *tunnelRuntimeStats) setError(msg string) {
	s.mu.Lock()
	s.lastError = msg
	s.mu.Unlock()
}

func (s *tunnelRuntimeStats) setHealth(status string, latencyMs, jitterMs, packetLoss float64, lastErr string) {
	s.mu.Lock()
	s.status = status
	s.latencyMs = math.Round(latencyMs*100) / 100
	s.jitterMs = math.Round(jitterMs*100) / 100
	s.packetLoss = math.Round(packetLoss*100) / 100
	s.lastError = lastErr
	s.lastChecked = time.Now().UTC()
	s.mu.Unlock()
}

func (s *tunnelRuntimeStats) snapshot(cfg agenthub.SyncTunnelItem) TunnelStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return TunnelStatus{
		TunnelID:      cfg.TunnelID,
		Name:          cfg.Name,
		Role:          cfg.Role,
		Mode:          cfg.Mode,
		Protocol:      cfg.Protocol,
		ListenPort:    cfg.ListenPort,
		TargetPort:    cfg.TargetPort,
		TransportPort: cfg.TransportPort,
		PeerHost:      cfg.PeerHost,
		MTU:           cfg.MTU,
		Status:        s.status,
		LatencyMs:     s.latencyMs,
		JitterMs:      s.jitterMs,
		PacketLoss:    s.packetLoss,
		RxBytes:       s.rxBytes.Load(),
		TxBytes:       s.txBytes.Load(),
		LastError:     s.lastError,
		LastChecked:   s.lastChecked,
	}
}

type TunnelStatus struct {
	TunnelID      int64     `json:"tunnel_id"`
	Name          string    `json:"name"`
	Role          string    `json:"role"`
	Mode          string    `json:"mode"`
	Protocol      string    `json:"protocol"`
	ListenPort    int       `json:"listen_port"`
	TargetPort    int       `json:"target_port"`
	TransportPort int       `json:"transport_port"`
	PeerHost      string    `json:"peer_host"`
	MTU           int       `json:"mtu"`
	Status        string    `json:"status"`
	LatencyMs     float64   `json:"latency_ms"`
	JitterMs      float64   `json:"jitter_ms"`
	PacketLoss    float64   `json:"packet_loss"`
	RxBytes       int64     `json:"rx_bytes"`
	TxBytes       int64     `json:"tx_bytes"`
	LastError     string    `json:"last_error,omitempty"`
	LastChecked   time.Time `json:"last_checked,omitempty"`
}

type managedTunnel struct {
	cfg    agenthub.SyncTunnelItem
	cfgKey string
	runner tunnelRunner
	stats  *tunnelRuntimeStats
}

type Manager struct {
	dataDir       string
	probeInterval time.Duration

	mu      sync.RWMutex
	active  map[int64]*managedTunnel
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	started bool
}

func NewManager(dataDir string) *Manager {
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{
		dataDir:       dataDir,
		probeInterval: 10 * time.Second,
		active:        make(map[int64]*managedTunnel),
		ctx:           ctx,
		cancel:        cancel,
	}
}

func (m *Manager) SetProbeInterval(d time.Duration) {
	if d > 0 {
		m.probeInterval = d
	}
}

func (m *Manager) StartHealthLoop() {
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return
	}
	m.started = true
	interval := m.probeInterval
	m.mu.Unlock()

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-m.ctx.Done():
				return
			case <-ticker.C:
				m.ProbeNow(m.ctx)
			}
		}
	}()
}

func (m *Manager) LoadPersistedState() error {
	if m.dataDir == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(m.dataDir, "tunnels_state.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var payload agenthub.SyncTunnelsPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return err
	}
	return m.Reconcile(payload.Tunnels)
}

func (m *Manager) PersistState(payload agenthub.SyncTunnelsPayload) error {
	if m.dataDir == "" {
		return nil
	}
	if err := os.MkdirAll(m.dataDir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	dst := filepath.Join(m.dataDir, "tunnels_state.json")
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func (m *Manager) Reconcile(items []agenthub.SyncTunnelItem) error {
	desired := make(map[int64]agenthub.SyncTunnelItem, len(items))
	for _, item := range items {
		if !item.Enabled {
			continue
		}
		desired[item.TunnelID] = item
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	var errs []string
	for id, cur := range m.active {
		next, exists := desired[id]
		if !exists || tunnelConfigKey(next) != cur.cfgKey {
			cur.runner.Stop()
			delete(m.active, id)
		}
	}

	for id, cfg := range desired {
		if _, exists := m.active[id]; exists {
			continue
		}
		stats := newTunnelRuntimeStats()
		runner, err := startTunnelRunner(m.ctx, cfg, stats)
		if err != nil {
			errs = append(errs, fmt.Sprintf("tunnel %d (%s): %v", id, cfg.Name, err))
			continue
		}
		m.active[id] = &managedTunnel{
			cfg:    cfg,
			cfgKey: tunnelConfigKey(cfg),
			runner: runner,
			stats:  stats,
		}
	}

	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (m *Manager) ProbeNow(ctx context.Context) {
	m.mu.RLock()
	list := make([]*managedTunnel, 0, len(m.active))
	for _, mt := range m.active {
		if mt.cfg.Role == "iran" {
			list = append(list, mt)
		}
	}
	m.mu.RUnlock()

	var wg sync.WaitGroup
	for _, mt := range list {
		wg.Add(1)
		go func(t *managedTunnel) {
			defer wg.Done()
			rtt, jitter, loss, err := t.runner.Probe(ctx, 4, 1500*time.Millisecond)
			status := ClassifyHealth(loss, err == nil)
			errMsg := ""
			if err != nil {
				errMsg = err.Error()
			}
			t.stats.setHealth(status, rtt, jitter, loss, errMsg)
		}(mt)
	}
	wg.Wait()
}

func (m *Manager) TestTunnel(ctx context.Context, tunnelID int64, timeout time.Duration) LinkTestResult {
	m.mu.RLock()
	mt, ok := m.active[tunnelID]
	m.mu.RUnlock()
	if !ok || mt == nil {
		return LinkTestResult{
			Reachable:  false,
			PacketLoss: 100,
			Error:      "tunnel is not active on this relay",
		}
	}
	res := mt.runner.TestLink(ctx, timeout)
	status := ClassifyHealth(res.PacketLoss, res.Reachable)
	mt.stats.setHealth(status, res.LatencyMs, res.JitterMs, res.PacketLoss, res.Error)
	return res
}

func ClassifyHealth(packetLoss float64, reachable bool) string {
	if !reachable || packetLoss >= 80.0 {
		return "down"
	}
	if packetLoss >= 20.0 {
		return "degraded"
	}
	return "up"
}

func (m *Manager) CollectTelemetry() []agenthub.TunnelTelemetryItem {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]agenthub.TunnelTelemetryItem, 0, len(m.active))
	for _, mt := range m.active {
		if mt.cfg.Role != "iran" {
			continue
		}
		snap := mt.stats.snapshot(mt.cfg)
		out = append(out, agenthub.TunnelTelemetryItem{
			TunnelID:   snap.TunnelID,
			Status:     snap.Status,
			LatencyMs:  snap.LatencyMs,
			JitterMs:   snap.JitterMs,
			PacketLoss: snap.PacketLoss,
			RxBytes:    snap.RxBytes,
			TxBytes:    snap.TxBytes,
			LastError:  snap.LastError,
		})
	}
	return out
}

func (m *Manager) Snapshot() []TunnelStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]TunnelStatus, 0, len(m.active))
	for _, mt := range m.active {
		out = append(out, mt.stats.snapshot(mt.cfg))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].TunnelID < out[j].TunnelID
	})
	return out
}

func (m *Manager) ActiveCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.active)
}

func (m *Manager) StopAll() {
	m.cancel()
	m.mu.Lock()
	for id, mt := range m.active {
		mt.runner.Stop()
		delete(m.active, id)
	}
	m.mu.Unlock()
	m.wg.Wait()
}

func startTunnelRunner(ctx context.Context, cfg agenthub.SyncTunnelItem, stats *tunnelRuntimeStats) (tunnelRunner, error) {
	mode := NormalizeMode(cfg.Mode)
	if mode == "direct" {
		return startDirectTunnel(ctx, cfg, stats)
	}
	return startReverseTunnel(ctx, cfg, stats)
}

func tunnelConfigKey(cfg agenthub.SyncTunnelItem) string {
	raw, _ := json.Marshal(cfg)
	return string(raw)
}
