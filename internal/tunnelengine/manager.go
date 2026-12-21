package tunnelengine

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mixgate/internal/agenthub"
	"mixgate/internal/models"
	"mixgate/internal/selfupdate"
	"mixgate/internal/tunnelengine/external"
)

type LinkTestResult struct {
	Reachable      bool     `json:"reachable"`
	TargetPortOpen bool     `json:"target_port_open"`
	LatencyMs      float64  `json:"latency_ms"`
	JitterMs       float64  `json:"jitter_ms"`
	PacketLoss     float64  `json:"packet_loss"`
	Error          string   `json:"error,omitempty"`
	Detail         string   `json:"detail,omitempty"`
	RequiredPorts  []string `json:"required_ports,omitempty"`
}

type tunnelRunner interface {
	Stop()
	Probe(ctx context.Context, count int, timeout time.Duration) (latencyMs float64, jitterMs float64, packetLoss float64, err error)
	TestLink(ctx context.Context, timeout time.Duration) LinkTestResult
}

type externalRunnerAdapter struct {
	runner *external.ProcessRunner
}

func (a *externalRunnerAdapter) Stop() {
	a.runner.Stop()
}

func (a *externalRunnerAdapter) Probe(ctx context.Context, count int, timeout time.Duration) (float64, float64, float64, error) {
	return a.runner.Probe(ctx, count, timeout)
}

func (a *externalRunnerAdapter) TestLink(ctx context.Context, timeout time.Duration) LinkTestResult {
	reach, open, lat, loss, errMsg, detail := a.runner.TestLink(ctx, timeout)
	return LinkTestResult{
		Reachable:      reach,
		TargetPortOpen: open,
		LatencyMs:      lat,
		PacketLoss:     loss,
		Error:          errMsg,
		Detail:         detail,
	}
}

type tunnelRuntimeStats struct {
	rxBytes     atomic.Int64
	txBytes     atomic.Int64
	activeConns atomic.Int64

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

func (s *tunnelRuntimeStats) SetRxTx(rx, tx int64) {
	if rx > s.rxBytes.Load() {
		s.rxBytes.Store(rx)
	}
	if tx > s.txBytes.Load() {
		s.txBytes.Store(tx)
	}
}

func (s *tunnelRuntimeStats) SetActiveConns(n int64) {
	s.activeConns.Store(n)
}

func (s *tunnelRuntimeStats) SetError(msg string) {
	s.setError(msg)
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
	eng := NormalizeEngine(cfg.Engine)
	conns := int(s.activeConns.Load())
	diag := s.lastError
	if diag == "" && cfg.Role == "iran" && conns > 0 {
		diag = fmt.Sprintf("listening on :%d, %d active pool conn(s)", cfg.ListenPort, conns)
	}
	return TunnelStatus{
		TunnelID:      cfg.TunnelID,
		Name:          cfg.Name,
		Role:          cfg.Role,
		Engine:        eng,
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
		ActiveConns:   conns,
		LastError:     s.lastError,
		Diagnostic:    diag,
		LastChecked:   s.lastChecked,
	}
}

type TunnelStatus struct {
	TunnelID      int64     `json:"tunnel_id"`
	Name          string    `json:"name"`
	Role          string    `json:"role"`
	Engine        string    `json:"engine"`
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
	ActiveConns   int       `json:"active_conns"`
	LastError     string    `json:"last_error,omitempty"`
	Diagnostic    string    `json:"diagnostic,omitempty"`
	LastChecked   time.Time `json:"last_checked,omitempty"`
}

type managedTunnel struct {
	cfg    agenthub.SyncTunnelItem
	cfgKey string
	runner tunnelRunner
	stats  *tunnelRuntimeStats
}

type pendingReconcile struct {
	items  []agenthub.SyncTunnelItem
	onDone []func(error)
}

type Manager struct {
	dataDir         string
	enginesDir      string
	probeInterval   time.Duration
	masterBaseURL   string
	masterTLSConfig *tls.Config

	reconcileMu     sync.Mutex
	mu              sync.RWMutex
	active          map[int64]*managedTunnel
	failed          map[int64]*managedTunnel
	reservedPorts   map[int]bool
	ctx             context.Context
	cancel          context.CancelFunc
	wg              sync.WaitGroup
	started         bool
	workerStarted   bool
	pendingMu       sync.Mutex
	pending         *pendingReconcile
	reconcileSignal chan struct{}
}

func NewManager(dataDir string) *Manager {
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{
		dataDir:         dataDir,
		enginesDir:      external.DefaultEnginesDir,
		probeInterval:   10 * time.Second,
		active:          make(map[int64]*managedTunnel),
		failed:          make(map[int64]*managedTunnel),
		reservedPorts:   make(map[int]bool),
		ctx:             ctx,
		cancel:          cancel,
		reconcileSignal: make(chan struct{}, 1),
	}
}

func (m *Manager) SetReservedPorts(ports ...int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range ports {
		if p > 0 {
			m.reservedPorts[p] = true
		}
	}
}

func (m *Manager) isPortReserved(port int) bool {
	if port <= 0 {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.reservedPorts[port]
}

func (m *Manager) EnqueueReconcile(items []agenthub.SyncTunnelItem, onDone func(error)) {
	copied := make([]agenthub.SyncTunnelItem, len(items))
	copy(copied, items)

	m.ensureReconcileWorker()

	m.pendingMu.Lock()
	if m.pending == nil {
		m.pending = &pendingReconcile{items: copied}
	} else {
		m.pending.items = copied
	}
	if onDone != nil {
		m.pending.onDone = append(m.pending.onDone, onDone)
	}
	m.pendingMu.Unlock()

	select {
	case m.reconcileSignal <- struct{}{}:
	default:
	}
}

func (m *Manager) ensureReconcileWorker() {
	m.mu.Lock()
	if m.workerStarted {
		m.mu.Unlock()
		return
	}
	m.workerStarted = true
	m.mu.Unlock()

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		for {
			select {
			case <-m.ctx.Done():
				return
			case <-m.reconcileSignal:
				for {
					m.pendingMu.Lock()
					job := m.pending
					m.pending = nil
					m.pendingMu.Unlock()
					if job == nil {
						break
					}
					err := m.reconcileSafe(job.items)
					for _, cb := range job.onDone {
						func(fn func(error)) {
							defer func() { _ = recover() }()
							fn(err)
						}(cb)
					}
					if m.ctx.Err() != nil {
						return
					}
				}
			}
		}
	}()
}

func (m *Manager) reconcileSafe(items []agenthub.SyncTunnelItem) (err error) {
	defer func() {
		if rec := recover(); rec != nil {
			err = fmt.Errorf("tunnel reconcile panic recovered: %v", rec)
		}
	}()
	return m.Reconcile(items)
}

func stopRunnerWithTimeout(r tunnelRunner, timeout time.Duration) {
	if r == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = recover() }()
		r.Stop()
	}()
	select {
	case <-done:
	case <-time.After(timeout):
	}
}

func (m *Manager) SetEnginesDir(dir string) {
	if strings.TrimSpace(dir) != "" {
		m.enginesDir = strings.TrimSpace(dir)
	}
}

func (m *Manager) SetMasterRelay(baseURL string, tlsCfg *tls.Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.masterBaseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if tlsCfg != nil {
		m.masterTLSConfig = tlsCfg.Clone()
	} else {
		m.masterTLSConfig = nil
	}
}

func (m *Manager) resolveRelayInstallOptions(engine, targetVer, artifactPath string, force bool) *external.InstallOptions {
	m.mu.RLock()
	baseURL := m.masterBaseURL
	tlsCfg := m.masterTLSConfig
	m.mu.RUnlock()

	opts := &external.InstallOptions{
		EnginesDir: m.enginesDir,
		Force:      force,
	}
	if baseURL == "" {
		return opts
	}

	var masterURL string
	p := strings.TrimSpace(artifactPath)
	if strings.HasPrefix(p, "https://") || strings.HasPrefix(p, "http://") {
		masterURL = p
	} else if p != "" {
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		masterURL = baseURL + p
	} else {
		ver := strings.TrimSpace(targetVer)
		if ver == "" {
			ver = "latest"
		}
		mappedArch, err := selfupdate.MapArch(runtime.GOARCH)
		if err != nil {
			mappedArch = "amd64"
		}
		masterURL = fmt.Sprintf("%s/agent/artifacts/%s/%s/%s", baseURL, strings.ToLower(strings.TrimSpace(engine)), ver, mappedArch)
	}

	var masterClient *http.Client
	if tlsCfg != nil {
		masterClient = selfupdate.NewStreamingHTTPClient(tlsCfg)
	}
	opts.MasterArtifactURL = masterURL
	opts.MasterHTTPClient = masterClient
	return opts
}

func (m *Manager) DetectEngines() map[string]models.TunnelEngineInfo {
	return external.DetectInstalledEngines(m.enginesDir)
}

func (m *Manager) InstallEngine(ctx context.Context, engine, targetVer string) (models.TunnelEngineInfo, error) {
	return m.InstallEngineWithRelay(ctx, engine, targetVer, "")
}

func (m *Manager) InstallEngineWithRelay(ctx context.Context, engine, targetVer, masterArtifactURL string) (models.TunnelEngineInfo, error) {
	opts := m.resolveRelayInstallOptions(engine, targetVer, masterArtifactURL, true)
	return external.InstallEngine(ctx, m.enginesDir, engine, targetVer, opts)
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
		defer func() { _ = recover() }()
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
	m.reconcileMu.Lock()
	defer m.reconcileMu.Unlock()

	desired := make(map[int64]agenthub.SyncTunnelItem, len(items))
	for _, item := range items {
		if !item.Enabled {
			continue
		}
		desired[item.TunnelID] = item
	}

	var toStop []tunnelRunner
	var toStart []agenthub.SyncTunnelItem

	m.mu.Lock()
	for id, cur := range m.active {
		next, exists := desired[id]
		if !exists || tunnelConfigKey(next) != cur.cfgKey {
			toStop = append(toStop, cur.runner)
			delete(m.active, id)
		}
	}
	for id := range m.failed {
		if _, exists := desired[id]; !exists {
			delete(m.failed, id)
		}
	}
	for id, cfg := range desired {
		if _, exists := m.active[id]; !exists {
			toStart = append(toStart, cfg)
		}
	}
	m.mu.Unlock()

	for _, r := range toStop {
		stopRunnerWithTimeout(r, 5*time.Second)
	}

	var errs []string
	for _, cfg := range toStart {
		if m.ctx.Err() != nil {
			break
		}
		id := cfg.TunnelID
		if err := m.validateTunnelPorts(cfg); err != nil {
			stats := newTunnelRuntimeStats()
			stats.setHealth("down", 0, 0, 100, err.Error())
			m.mu.Lock()
			m.failed[id] = &managedTunnel{
				cfg:    cfg,
				cfgKey: tunnelConfigKey(cfg),
				stats:  stats,
			}
			m.mu.Unlock()
			errs = append(errs, fmt.Sprintf("tunnel %d (%s): %v", id, cfg.Name, err))
			continue
		}

		stats := newTunnelRuntimeStats()
		runner, err := m.startTunnelRunnerSafe(m.ctx, cfg, stats)
		if err != nil {
			stats.setHealth("down", 0, 0, 100, err.Error())
			m.mu.Lock()
			m.failed[id] = &managedTunnel{
				cfg:    cfg,
				cfgKey: tunnelConfigKey(cfg),
				stats:  stats,
			}
			m.mu.Unlock()
			errs = append(errs, fmt.Sprintf("tunnel %d (%s): %v", id, cfg.Name, err))
			continue
		}
		m.mu.Lock()
		delete(m.failed, id)
		m.active[id] = &managedTunnel{
			cfg:    cfg,
			cfgKey: tunnelConfigKey(cfg),
			runner: runner,
			stats:  stats,
		}
		m.mu.Unlock()
	}

	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (m *Manager) validateTunnelPorts(cfg agenthub.SyncTunnelItem) error {
	if cfg.Role == "iran" && m.isPortReserved(cfg.ListenPort) {
		return fmt.Errorf("listen port %d conflicts with reserved agent control port", cfg.ListenPort)
	}
	if cfg.TransportPort > 0 && m.isPortReserved(cfg.TransportPort) {
		return fmt.Errorf("transport port %d conflicts with reserved agent control port", cfg.TransportPort)
	}
	return nil
}

func (m *Manager) startTunnelRunnerSafe(ctx context.Context, cfg agenthub.SyncTunnelItem, stats *tunnelRuntimeStats) (runner tunnelRunner, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			runner = nil
			err = fmt.Errorf("tunnel start panic recovered: %v", rec)
		}
	}()
	return m.startTunnelRunner(ctx, cfg, stats)
}

func (m *Manager) ProbeNow(ctx context.Context) {
	m.mu.RLock()
	list := make([]*managedTunnel, 0, len(m.active))
	for _, mt := range m.active {
		if mt.cfg.Role == "iran" {
			list = append(list, mt)
		} else if mt.stats.activeConns.Load() > 0 || mt.stats.rxBytes.Load() > 0 || mt.stats.txBytes.Load() > 0 {
			mt.stats.setError("")
		}
	}
	m.mu.RUnlock()

	var wg sync.WaitGroup
	for _, mt := range list {
		wg.Add(1)
		go func(t *managedTunnel) {
			defer wg.Done()
			defer func() {
				if rec := recover(); rec != nil {
					t.stats.setHealth("down", 0, 0, 100, fmt.Sprintf("probe panic recovered: %v", rec))
				}
			}()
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
	res.RequiredPorts = RequiredIranPorts(mt.cfg)
	status := ClassifyHealth(res.PacketLoss, res.Reachable)
	errMsg := res.Error
	if status == "up" && res.TargetPortOpen {
		errMsg = ""
		res.Error = ""
	}
	mt.stats.setHealth(status, res.LatencyMs, res.JitterMs, res.PacketLoss, errMsg)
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
	out := make([]agenthub.TunnelTelemetryItem, 0, len(m.active)+len(m.failed))
	for _, mt := range m.active {
		snap := mt.stats.snapshot(mt.cfg)
		out = append(out, agenthub.TunnelTelemetryItem{
			TunnelID:    snap.TunnelID,
			Role:        mt.cfg.Role,
			Status:      snap.Status,
			LatencyMs:   snap.LatencyMs,
			JitterMs:    snap.JitterMs,
			PacketLoss:  snap.PacketLoss,
			RxBytes:     snap.RxBytes,
			TxBytes:     snap.TxBytes,
			ActiveConns: snap.ActiveConns,
			LastError:   snap.LastError,
			Diagnostic:  snap.Diagnostic,
		})
	}
	for _, mt := range m.failed {
		snap := mt.stats.snapshot(mt.cfg)
		out = append(out, agenthub.TunnelTelemetryItem{
			TunnelID:    snap.TunnelID,
			Role:        mt.cfg.Role,
			Status:      "down",
			PacketLoss:  100,
			LastError:   snap.LastError,
			Diagnostic:  snap.Diagnostic,
		})
	}
	return out
}

func (m *Manager) Snapshot() []TunnelStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]TunnelStatus, 0, len(m.active)+len(m.failed))
	for _, mt := range m.active {
		out = append(out, mt.stats.snapshot(mt.cfg))
	}
	for _, mt := range m.failed {
		out = append(out, mt.stats.snapshot(mt.cfg))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].TunnelID < out[j].TunnelID
	})
	return out
}

func (m *Manager) TotalActiveConns() int64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var total int64
	for _, mt := range m.active {
		total += mt.stats.activeConns.Load()
	}
	return total
}

func (m *Manager) ActiveCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.active)
}

func (m *Manager) StopAll() {
	m.cancel()
	m.mu.Lock()
	toStop := make([]tunnelRunner, 0, len(m.active))
	for id, mt := range m.active {
		toStop = append(toStop, mt.runner)
		delete(m.active, id)
	}
	m.failed = make(map[int64]*managedTunnel)
	m.mu.Unlock()
	for _, r := range toStop {
		stopRunnerWithTimeout(r, 5*time.Second)
	}
	m.wg.Wait()
}

func (m *Manager) startTunnelRunner(ctx context.Context, cfg agenthub.SyncTunnelItem, stats *tunnelRuntimeStats) (tunnelRunner, error) {
	eng := NormalizeEngine(cfg.Engine)
	if eng != "native" {
		opts := m.resolveRelayInstallOptions(eng, "latest", "", false)
		r, err := external.StartProcessRunnerWithOptions(ctx, m.dataDir, m.enginesDir, cfg, stats, opts)
		if err != nil {
			return nil, err
		}
		return &externalRunnerAdapter{runner: r}, nil
	}

	mode := NormalizeMode(cfg.Mode)
	switch mode {
	case "direct":
		return startDirectTunnel(ctx, cfg, stats)
	case "udp":
		return startRawUDPReverseTunnel(ctx, cfg, stats)
	case "udp_quic":
		return startQUICReverseTunnel(ctx, cfg, stats)
	case "icmp":
		return startICMPTunnel(ctx, cfg, stats)
	default:
		return startReverseTunnel(ctx, cfg, stats)
	}
}

func tunnelConfigKey(cfg agenthub.SyncTunnelItem) string {
	raw, _ := json.Marshal(cfg)
	return string(raw)
}
