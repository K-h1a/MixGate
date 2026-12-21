package external

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mixgate/internal/agenthub"
)

type StatsSink interface {
	SetRxTx(rx, tx int64)
	SetActiveConns(n int64)
	SetError(msg string)
}

type ProcessRunner struct {
	cfg        agenthub.SyncTunnelItem
	dataDir    string
	enginesDir string
	sink       StatsSink

	ctx        context.Context
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	httpClient *http.Client

	binPath    string
	configPath string
	statsPort  int
	ppShim     *ProxyProtoShim

	mu          sync.RWMutex
	running     bool
	lastLog     string
	startErr    string
	activeCmd   *exec.Cmd
	restartCnt  atomic.Int64
	lastRxBytes atomic.Int64
	lastTxBytes atomic.Int64
	lastConns   atomic.Int64
}

func StartProcessRunner(parent context.Context, dataDir, enginesDir string, cfg agenthub.SyncTunnelItem, sink StatsSink) (*ProcessRunner, error) {
	return StartProcessRunnerWithOptions(parent, dataDir, enginesDir, cfg, sink, nil)
}

func StartProcessRunnerWithOptions(parent context.Context, dataDir, enginesDir string, cfg agenthub.SyncTunnelItem, sink StatsSink, installOpts *InstallOptions) (*ProcessRunner, error) {
	ctx, cancel := context.WithCancel(parent)
	r := &ProcessRunner{
		cfg:        cfg,
		dataDir:    dataDir,
		enginesDir: ResolveEnginesDir(enginesDir),
		sink:       sink,
		ctx:        ctx,
		cancel:     cancel,
		httpClient: &http.Client{Timeout: 2 * time.Second},
	}

	binPath, err := EnsureEngineBinary(ctx, r.enginesDir, cfg.Engine, installOpts)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("ensure %s binary: %w", cfg.Engine, err)
	}
	r.binPath = binPath

	cfgDir := filepath.Join(dataDir, "engines", "configs")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		cancel()
		return nil, err
	}
	certsDir := filepath.Join(dataDir, "engines", "certs")

	var cfgContent string
	var ext string
	switch strings.ToLower(cfg.Engine) {
	case "backhaul":
		ext = "toml"
		if cfg.Role == "iran" {
			r.statsPort = allocateEphemeralLoopbackPort()
		}
		certPath := cfg.TLSCertPath
		keyPath := cfg.TLSKeyPath
		if cfg.Role == "iran" && (cfg.Mode == "wss" || cfg.Mode == "wssmux") && (certPath == "" || keyPath == "") {
			cPath, kPath, cErr := EnsureSelfSignedPEM(certsDir, fmt.Sprintf("backhaul_%d", cfg.TunnelID), cfg.SNI)
			if cErr != nil {
				cancel()
				return nil, cErr
			}
			certPath, keyPath = cPath, kPath
		}
		cfgContent, err = GenerateBackhaulTOML(cfg, r.statsPort, certPath, keyPath)
	case "rathole":
		ext = "toml"
		certPath := cfg.TLSCertPath
		keyPath := cfg.TLSKeyPath
		if cfg.Mode == "tls" && certPath == "" {
			cPath, kPath, cErr := EnsureSelfSignedPEM(certsDir, fmt.Sprintf("rathole_%d", cfg.TunnelID), cfg.SNI)
			if cErr != nil {
				cancel()
				return nil, cErr
			}
			certPath, keyPath = cPath, kPath
		}
		tcpBindOverride := ""
		carryTCP := cfg.CarryTCP || (!cfg.CarryTCP && !cfg.CarryUDP)
		if cfg.Role == "iran" && cfg.SendProxyProtocol && carryTCP {
			internalPort := allocateEphemeralLoopbackPort()
			if internalPort <= 0 {
				cancel()
				return nil, fmt.Errorf("allocate rathole proxyproto internal port failed")
			}
			tcpBindOverride = fmt.Sprintf("127.0.0.1:%d", internalPort)
			shim, sErr := StartProxyProtoShim(ctx, fmt.Sprintf("0.0.0.0:%d", cfg.ListenPort), tcpBindOverride, cfg.ProxyProtocolVersion)
			if sErr != nil {
				cancel()
				return nil, sErr
			}
			r.ppShim = shim
		}
		cfgContent, err = GenerateRatholeTOMLWithBindAddr(cfg, certPath, keyPath, tcpBindOverride)
	case "gost":
		ext = "yaml"
		r.statsPort = allocateEphemeralLoopbackPort()
		cfgContent, err = GenerateGOSTYAML(cfg, r.statsPort)
	default:
		cancel()
		return nil, fmt.Errorf("unsupported external engine: %s", cfg.Engine)
	}
	if err != nil {
		if r.ppShim != nil {
			r.ppShim.Stop()
		}
		cancel()
		return nil, err
	}

	r.configPath = filepath.Join(cfgDir, fmt.Sprintf("%s_%d_%s.%s", cfg.Engine, cfg.TunnelID, cfg.Role, ext))
	if err := os.WriteFile(r.configPath, []byte(cfgContent), 0o600); err != nil {
		cancel()
		return nil, err
	}

	r.wg.Add(1)
	go r.superviseLoop()

	if r.statsPort > 0 {
		r.wg.Add(1)
		go r.scrapeStatsLoop()
	}

	return r, nil
}

func (r *ProcessRunner) Stop() {
	r.cancel()
	if r.ppShim != nil {
		r.ppShim.Stop()
	}
	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		r.mu.RLock()
		cmd := r.activeCmd
		r.mu.RUnlock()
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
	if r.configPath != "" {
		_ = os.Remove(r.configPath)
	}
}

func (r *ProcessRunner) superviseLoop() {
	defer r.wg.Done()
	defer func() {
		if rec := recover(); rec != nil {
			msg := fmt.Sprintf("%s supervisor panic recovered: %v", r.cfg.Engine, rec)
			r.setRunState(false, msg)
			if r.sink != nil {
				r.sink.SetError(msg)
			}
		}
	}()
	backoff := 1 * time.Second
	for {
		if r.ctx.Err() != nil {
			return
		}
		cmd := r.buildCommand()
		stdoutPipe, _ := cmd.StdoutPipe()
		stderrPipe, _ := cmd.StderrPipe()

		if err := cmd.Start(); err != nil {
			msg := fmt.Sprintf("%s start failed: %v", r.cfg.Engine, err)
			r.setRunState(false, msg)
			if r.sink != nil {
				r.sink.SetError(msg)
			}
			if !sleepContext(r.ctx, backoff) {
				return
			}
			if backoff < 15*time.Second {
				backoff *= 2
			}
			continue
		}

		r.mu.Lock()
		r.activeCmd = cmd
		r.mu.Unlock()

		r.setRunState(true, "")
		if r.sink != nil {
			r.sink.SetError("")
		}
		backoff = 1 * time.Second

		var logWG sync.WaitGroup
		capturePipe := func(pipe io.ReadCloser) {
			if pipe == nil {
				return
			}
			logWG.Add(1)
			go func() {
				defer logWG.Done()
				defer func() {
					_ = recover()
				}()
				sc := bufio.NewScanner(pipe)
				for sc.Scan() {
					line := strings.TrimSpace(sc.Text())
					if line != "" {
						r.recordLogLine(line)
					}
				}
			}()
		}
		capturePipe(stdoutPipe)
		capturePipe(stderrPipe)

		waitErr := cmd.Wait()
		logWG.Wait()
		r.mu.Lock()
		if r.activeCmd == cmd {
			r.activeCmd = nil
		}
		r.mu.Unlock()
		r.setRunState(false, "")

		if r.ctx.Err() != nil {
			return
		}
		r.restartCnt.Add(1)
		tail := r.getLastLog()
		errMsg := fmt.Sprintf("%s exited unexpectedly", r.cfg.Engine)
		if waitErr != nil {
			errMsg = fmt.Sprintf("%s exited: %v", r.cfg.Engine, waitErr)
		}
		if tail != "" {
			errMsg = errMsg + " (" + tail + ")"
		}
		if r.sink != nil {
			r.sink.SetError(errMsg)
		}
		if !sleepContext(r.ctx, backoff) {
			return
		}
		if backoff < 15*time.Second {
			backoff *= 2
		}
	}
}

func (r *ProcessRunner) buildCommand() *exec.Cmd {
	switch strings.ToLower(r.cfg.Engine) {
	case "backhaul":
		return exec.CommandContext(r.ctx, r.binPath, "-c", r.configPath)
	case "rathole":
		cmd := exec.CommandContext(r.ctx, r.binPath, r.configPath)
		cmd.Env = append(os.Environ(), "RUST_LOG=info")
		return cmd
	case "gost":
		return exec.CommandContext(r.ctx, r.binPath, "-C", r.configPath)
	default:
		return exec.CommandContext(r.ctx, r.binPath, r.configPath)
	}
}

func (r *ProcessRunner) setRunState(running bool, errMsg string) {
	r.mu.Lock()
	r.running = running
	if errMsg != "" {
		r.startErr = errMsg
	}
	r.mu.Unlock()
}

func (r *ProcessRunner) recordLogLine(line string) {
	if len(line) > 240 {
		line = line[:240]
	}
	r.mu.Lock()
	r.lastLog = line
	running := r.running
	r.mu.Unlock()
	if !running && r.sink != nil {
		lower := strings.ToLower(line)
		if strings.Contains(lower, "error") || strings.Contains(lower, "failed") || strings.Contains(lower, "refused") || strings.Contains(lower, "timeout") {
			r.sink.SetError(fmt.Sprintf("%s: %s", r.cfg.Engine, line))
		}
	}
}

func (r *ProcessRunner) getLastLog() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.lastLog
}

func (r *ProcessRunner) IsRunning() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.running
}

func (r *ProcessRunner) scrapeStatsLoop() {
	defer r.wg.Done()
	defer func() {
		if rec := recover(); rec != nil && r.sink != nil {
			r.sink.SetError(fmt.Sprintf("%s stats panic recovered: %v", r.cfg.Engine, rec))
		}
	}()
	ticker := time.NewTicker(8 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-ticker.C:
			r.scrapeOnce()
		}
	}
}

func (r *ProcessRunner) scrapeOnce() {
	if !r.IsRunning() || r.statsPort <= 0 || r.sink == nil {
		return
	}
	switch strings.ToLower(r.cfg.Engine) {
	case "gost":
		rx, tx, conns, err := r.scrapeGOSTMetrics()
		if err == nil {
			r.lastRxBytes.Store(rx)
			r.lastTxBytes.Store(tx)
			r.lastConns.Store(conns)
			r.sink.SetRxTx(rx, tx)
			r.sink.SetActiveConns(conns)
			if rx > 0 || tx > 0 || conns > 0 {
				r.sink.SetError("")
			}
		}
	case "backhaul":
		rx, tx, conns, err := r.scrapeBackhaulStats()
		if err == nil {
			r.lastRxBytes.Store(rx)
			r.lastTxBytes.Store(tx)
			r.lastConns.Store(conns)
			r.sink.SetRxTx(rx, tx)
			r.sink.SetActiveConns(conns)
			if rx > 0 || tx > 0 || conns > 0 {
				r.sink.SetError("")
			}
		}
	}
}

func (r *ProcessRunner) scrapeGOSTMetrics() (rx, tx, conns int64, err error) {
	resp, err := r.httpClient.Get(fmt.Sprintf("http://127.0.0.1:%d/metrics", r.statsPort))
	if err != nil {
		return 0, 0, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, 0, 0, fmt.Errorf("gost metrics status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	if err != nil {
		return 0, 0, 0, err
	}
	return ParseGOSTPrometheusMetrics(string(body)), ParseGOSTPrometheusOutputMetrics(string(body)), ParseGOSTPrometheusInFlight(string(body)), nil
}

func ParseGOSTPrometheusMetrics(text string) int64 {
	return sumPrometheusMetric(text, "gost_service_transfer_input_bytes_total")
}

func ParseGOSTPrometheusOutputMetrics(text string) int64 {
	return sumPrometheusMetric(text, "gost_service_transfer_output_bytes_total")
}

func ParseGOSTPrometheusInFlight(text string) int64 {
	return sumPrometheusMetric(text, "gost_service_requests_in_flight")
}

func sumPrometheusMetric(text, metricPrefix string) int64 {
	var total int64
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(trimmed, metricPrefix) {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}
		if v, err := strconv.ParseFloat(fields[len(fields)-1], 64); err == nil && v > 0 {
			total += int64(v)
		}
	}
	return total
}

func (r *ProcessRunner) scrapeBackhaulStats() (rx, tx, conns int64, err error) {
	resp, err := r.httpClient.Get(fmt.Sprintf("http://127.0.0.1:%d/stats", r.statsPort))
	if err != nil {
		return 0, 0, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, 0, 0, fmt.Errorf("backhaul stats status %d", resp.StatusCode)
	}
	var payload map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&payload); err != nil {
		return 0, 0, 0, err
	}
	rx = extractInt64Any(payload["rx_bytes"], payload["total_rx"], payload["bytes_received"])
	tx = extractInt64Any(payload["tx_bytes"], payload["total_tx"], payload["bytes_sent"])
	conns = extractInt64Any(payload["active_connections"], payload["connections"], payload["pool_size"])
	return rx, tx, conns, nil
}

func extractInt64Any(vals ...any) int64 {
	for _, v := range vals {
		switch n := v.(type) {
		case float64:
			return int64(n)
		case int64:
			return n
		case int:
			return int64(n)
		}
	}
	return 0
}

func (r *ProcessRunner) Probe(ctx context.Context, count int, timeout time.Duration) (latencyMs float64, jitterMs float64, packetLoss float64, err error) {
	if !r.IsRunning() {
		tail := r.getLastLog()
		if tail != "" {
			return 0, 0, 100, fmt.Errorf("%s process not running (%s)", r.cfg.Engine, tail)
		}
		return 0, 0, 100, fmt.Errorf("%s process not running", r.cfg.Engine)
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	if count <= 0 {
		count = 3
	}

	probeTargets := make([]string, 0, 2)
	if r.cfg.CarryTCP && r.cfg.ListenPort > 0 {
		probeTargets = append(probeTargets, fmt.Sprintf("127.0.0.1:%d", r.cfg.ListenPort))
	}
	if r.cfg.TransportPort > 0 {
		probeTargets = append(probeTargets, fmt.Sprintf("127.0.0.1:%d", r.cfg.TransportPort))
	}
	if len(probeTargets) == 0 && r.cfg.ListenPort > 0 {
		probeTargets = append(probeTargets, fmt.Sprintf("127.0.0.1:%d", r.cfg.ListenPort))
	}

	samples := make([]float64, 0, count)
	for _, target := range probeTargets {
		for i := 0; i < count; i++ {
			if ctx.Err() != nil {
				break
			}
			start := time.Now()
			d := &net.Dialer{Timeout: timeout}
			c, dErr := d.DialContext(ctx, "tcp", target)
			if dErr == nil {
				_ = c.Close()
				samples = append(samples, float64(time.Since(start).Microseconds())/1000.0)
			}
		}
		if len(samples) > 0 {
			break
		}
	}
	if len(samples) == 0 {
		if !r.cfg.CarryTCP || r.lastRxBytes.Load() > 0 || r.lastTxBytes.Load() > 0 || r.lastConns.Load() > 0 {
			if r.sink != nil {
				r.sink.SetError("")
			}
			return 1.0, 0, 0, nil
		}
		return 0, 0, 100, fmt.Errorf("%s listening port %s unreachable", r.cfg.Engine, probeTargets[0])
	}
	if r.sink != nil {
		r.sink.SetError("")
	}
	var sum float64
	for _, s := range samples {
		sum += s
	}
	avg := sum / float64(len(samples))
	loss := float64(count-len(samples)) / float64(count) * 100.0
	return math.Round(avg*100) / 100, 0, math.Round(loss*100) / 100, nil
}

func (r *ProcessRunner) TestLink(ctx context.Context, timeout time.Duration) (reachable bool, targetOpen bool, latencyMs float64, packetLoss float64, errMsg string, detail string) {
	if !r.IsRunning() {
		msg := fmt.Sprintf("%s process is not running", r.cfg.Engine)
		if tail := r.getLastLog(); tail != "" {
			msg += ": " + tail
		}
		return false, false, 0, 100, msg, msg
	}
	lat, _, loss, err := r.Probe(ctx, 3, timeout)
	if err != nil {
		return false, false, 0, 100, err.Error(), err.Error()
	}
	return true, true, lat, loss, "", fmt.Sprintf("%s engine (%s) active on :%d (RTT %.1f ms)", r.cfg.Engine, r.cfg.Mode, r.cfg.ListenPort, lat)
}

func allocateEphemeralLoopbackPort() int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
