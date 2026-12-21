package mixelagent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"mixgate/internal/agenthub"
	"mixgate/internal/models"
	"mixgate/internal/netprobe"
	"mixgate/internal/nodeagent/telemetry"
	"mixgate/internal/pki"
	"mixgate/internal/selfupdate"
	"mixgate/internal/tunnelengine"
	"mixgate/internal/version"
)

var AgentVersion = version.Version

type Config struct {
	NodeID      int64  `json:"node_id"`
	NodeUUID    string `json:"node_uuid"`
	MasterHost  string `json:"master_host"`
	MasterURL   string `json:"master_url,omitempty"`
	ControlPort int    `json:"control_port"`
	ServerName  string `json:"server_name"`
}

type EnrollRequest struct {
	Token        string `json:"token"`
	CSRPEM       string `json:"csr_pem"`
	Host         string `json:"host"`
	AgentVersion string `json:"agent_version"`
}

type EnrollResponse struct {
	NodeID        int64  `json:"node_id"`
	NodeUUID      string `json:"node_uuid"`
	ClientCertPEM string `json:"client_cert_pem"`
	CACertPEM     string `json:"ca_cert_pem"`
	ControlPort   int    `json:"control_port"`
	MasterVersion string `json:"master_version,omitempty"`
}

type StatusReport struct {
	Running      bool                        `json:"running"`
	AgentVersion string                      `json:"agent_version"`
	NodeID       int64                       `json:"node_id"`
	NodeUUID     string                      `json:"node_uuid"`
	Connected    bool                        `json:"connected"`
	Tunnels      []tunnelengine.TunnelStatus `json:"tunnels"`
	Timestamp    time.Time                   `json:"timestamp"`
}

type DoctorCheck struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

func Enroll(ctx context.Context, masterURL, token, dataDir, advertiseHost, caCertPath, caPinSHA256 string) (*Config, error) {
	if masterURL == "" || token == "" {
		return nil, errors.New("master URL and enrollment token are required")
	}
	parsedMaster, err := pki.ValidateEnrollURL(masterURL)
	if err != nil {
		return nil, err
	}
	var caPEM []byte
	if strings.TrimSpace(caCertPath) != "" {
		caPEM, err = os.ReadFile(strings.TrimSpace(caCertPath))
		if err != nil {
			return nil, fmt.Errorf("read ca cert %s: %w", caCertPath, err)
		}
	}
	enrollTLS, err := pki.BuildEnrollTLSConfig(caPEM, caPinSHA256)
	if err != nil {
		return nil, fmt.Errorf("init enrollment TLS config: %w", err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}

	keyPEM, csrPEM, err := pki.GenerateClientKeyAndCSR("mixel", pki.DefaultRSAKeyBits)
	if err != nil {
		return nil, fmt.Errorf("generate local key and CSR: %w", err)
	}

	keyPath := filepath.Join(dataDir, "agent.key")
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("write local private key: %w", err)
	}

	if advertiseHost == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			advertiseHost = h
		} else {
			advertiseHost = "127.0.0.1"
		}
	}

	reqBody, _ := json.Marshal(EnrollRequest{
		Token:        token,
		CSRPEM:       string(csrPEM),
		Host:         advertiseHost,
		AgentVersion: AgentVersion,
	})

	httpClient := &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: enrollTLS,
		},
	}

	endpoint := strings.TrimRight(masterURL, "/") + "/api/enroll"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("contact master enrollment endpoint: %w", err)
	}
	defer resp.Body.Close()

	rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("enrollment failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(rawResp)))
	}

	var enrollResp EnrollResponse
	if err := json.Unmarshal(rawResp, &enrollResp); err != nil {
		return nil, fmt.Errorf("decode enrollment response: %w", err)
	}

	if err := os.WriteFile(filepath.Join(dataDir, "agent.crt"), []byte(enrollResp.ClientCertPEM), 0o644); err != nil {
		return nil, fmt.Errorf("write client cert: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "ca.crt"), []byte(enrollResp.CACertPEM), 0o644); err != nil {
		return nil, fmt.Errorf("write CA cert: %w", err)
	}

	cfg := &Config{
		NodeID:      enrollResp.NodeID,
		NodeUUID:    enrollResp.NodeUUID,
		MasterHost:  parsedMaster.Hostname(),
		MasterURL:   strings.TrimRight(masterURL, "/"),
		ControlPort: enrollResp.ControlPort,
		ServerName:  "mixgate-master",
	}
	cfgBytes, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(filepath.Join(dataDir, "agent.json"), cfgBytes, 0o600); err != nil {
		return nil, fmt.Errorf("write agent config: %w", err)
	}
	if strings.TrimSpace(enrollResp.MasterVersion) != "" {
		_ = os.WriteFile(filepath.Join(dataDir, "master_version"), []byte(strings.TrimSpace(enrollResp.MasterVersion)+"\n"), 0o644)
	}
	return cfg, nil
}

type Agent struct {
	dataDir   string
	cfg       *Config
	tlsConfig *tls.Config
	tunnelMgr *tunnelengine.Manager
	telemetry *telemetry.Collector

	mu             sync.RWMutex
	connected      bool
	recentErrs     []string
	statusSrv      *http.Server
	statusPath     string
	updateMu       sync.Mutex
	updating       bool
	updateStatus   *agenthub.UpdateStatusPayload
	releaseBaseURL string
	exitFn         func(int)
}

func NewAgent(dataDir string) (*Agent, error) {
	cfgRaw, err := os.ReadFile(filepath.Join(dataDir, "agent.json"))
	if err != nil {
		return nil, fmt.Errorf("read agent.json: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
		return nil, fmt.Errorf("parse agent.json: %w", err)
	}

	caPEM, err := os.ReadFile(filepath.Join(dataDir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("read ca.crt: %w", err)
	}
	certPEM, err := os.ReadFile(filepath.Join(dataDir, "agent.crt"))
	if err != nil {
		return nil, fmt.Errorf("read agent.crt: %w", err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(dataDir, "agent.key"))
	if err != nil {
		return nil, fmt.Errorf("read agent.key: %w", err)
	}

	tlsCfg, err := pki.ClientTLSConfig(caPEM, certPEM, keyPEM, cfg.ServerName)
	if err != nil {
		return nil, fmt.Errorf("init mTLS client config: %w", err)
	}

	tunMgr := tunnelengine.NewManager(dataDir)
	if cfg.ControlPort > 0 {
		tunMgr.SetReservedPorts(cfg.ControlPort)
	}
	masterControlBase := ""
	if strings.TrimSpace(cfg.MasterHost) != "" && cfg.ControlPort > 0 {
		masterControlBase = fmt.Sprintf("https://%s", net.JoinHostPort(strings.TrimSpace(cfg.MasterHost), fmt.Sprintf("%d", cfg.ControlPort)))
		tunMgr.SetMasterRelay(masterControlBase, tlsCfg)
	}

	return &Agent{
		dataDir:        dataDir,
		cfg:            &cfg,
		tlsConfig:      tlsCfg,
		tunnelMgr:      tunMgr,
		telemetry:      telemetry.NewCollector(),
		statusPath:     filepath.Join(dataDir, "mixel.sock"),
		releaseBaseURL: selfupdate.DefaultReleaseBaseURL,
		exitFn:         os.Exit,
	}, nil
}

func (a *Agent) Run(ctx context.Context) error {
	if err := a.tunnelMgr.LoadPersistedState(); err != nil {
		log.Printf("mixel persisted tunnel state warning: %v", err)
	}
	a.tunnelMgr.StartHealthLoop()
	defer a.Stop()

	if err := a.startStatusSocket(); err != nil {
		log.Printf("mixel status socket warning: %v", err)
	}

	backoff := 2 * time.Second
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err := a.connectAndServe(ctx)
		if err != nil && ctx.Err() == nil {
			log.Printf("mixel control connection closed: %v (reconnecting in %s)", err, backoff)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
			if backoff < 30*time.Second {
				backoff *= 2
			}
		}
	}
}

func (a *Agent) Stop() {
	if a.statusSrv != nil {
		_ = a.statusSrv.Close()
	}
	if a.statusPath != "" {
		_ = os.Remove(a.statusPath)
	}
	a.tunnelMgr.StopAll()
}

func (a *Agent) startStatusSocket() error {
	_ = os.Remove(a.statusPath)
	ln, err := net.Listen("unix", a.statusPath)
	if err != nil {
		return err
	}
	_ = os.Chmod(a.statusPath, 0o600)

	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		a.mu.RLock()
		conn := a.connected
		a.mu.RUnlock()
		report := StatusReport{
			Running:      true,
			AgentVersion: AgentVersion,
			NodeID:       a.cfg.NodeID,
			NodeUUID:     a.cfg.NodeUUID,
			Connected:    conn,
			Tunnels:      a.tunnelMgr.Snapshot(),
			Timestamp:    time.Now().UTC(),
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(report)
	})
	a.statusSrv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		_ = a.statusSrv.Serve(ln)
	}()
	return nil
}

func (a *Agent) connectAndServe(ctx context.Context) error {
	wsURL := fmt.Sprintf("wss://%s:%d/agent/ws", a.cfg.MasterHost, a.cfg.ControlPort)
	dialer := websocket.Dialer{
		TLSClientConfig:  a.tlsConfig,
		HandshakeTimeout: 15 * time.Second,
	}
	ws, resp, err := dialer.DialContext(ctx, wsURL, nil)
	if err != nil {
		return err
	}
	defer ws.Close()
	if resp != nil {
		if mv := strings.TrimSpace(resp.Header.Get("X-MixGate-Master-Version")); mv != "" {
			_ = os.WriteFile(filepath.Join(a.dataDir, "master_version"), []byte(mv+"\n"), 0o644)
		}
	}

	a.mu.Lock()
	a.connected = true
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.connected = false
		a.mu.Unlock()
	}()

	var writeMu sync.Mutex
	sendEnvelope := func(env agenthub.Envelope) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return ws.WriteJSON(env)
	}

	hbStop := make(chan struct{})
	defer close(hbStop)

	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		_ = sendEnvelope(a.buildHeartbeatEnvelope())
		for {
			select {
			case <-hbStop:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := sendEnvelope(a.buildHeartbeatEnvelope()); err != nil {
					return
				}
			}
		}
	}()

	for {
		var env agenthub.Envelope
		if err := ws.ReadJSON(&env); err != nil {
			return err
		}
		if !agenthub.IsAllowedMessageType(env.Type) {
			continue
		}
		switch env.Type {
		case agenthub.TypeSyncTunnels:
			var tunState agenthub.SyncTunnelsPayload
			if err := json.Unmarshal(env.Payload, &tunState); err != nil {
				continue
			}
			_ = a.tunnelMgr.PersistState(tunState)
			ackRaw, _ := json.Marshal(agenthub.SyncAckPayload{
				Version: tunState.Version,
				Success: true,
				Message: "tunnel reconcile queued",
			})
			_ = sendEnvelope(agenthub.Envelope{
				Type:    agenthub.TypeSyncAck,
				Seq:     tunState.Version,
				Payload: ackRaw,
			})
			a.tunnelMgr.EnqueueReconcile(tunState.Tunnels, func(applyErr error) {
				if applyErr != nil {
					a.recordError("tunnel: " + applyErr.Error())
				}
				a.tunnelMgr.ProbeNow(ctx)
				_ = sendEnvelope(a.buildHeartbeatEnvelope())
			})

		case agenthub.TypeInstallEngine:
			var instReq agenthub.InstallEngineRequestPayload
			if err := json.Unmarshal(env.Payload, &instReq); err != nil {
				continue
			}
			go func(req agenthub.InstallEngineRequestPayload) {
				info, err := a.tunnelMgr.InstallEngineWithRelay(ctx, req.Engine, req.Version, req.MasterArtifactURL)
				resp := agenthub.InstallEngineResponsePayload{
					RequestID: req.RequestID,
					Engine:    req.Engine,
					Installed: info.Installed,
					Version:   info.Version,
					Path:      info.Path,
				}
				if err != nil {
					resp.Error = err.Error()
					a.recordError("engine install " + req.Engine + ": " + err.Error())
				}
				respRaw, _ := json.Marshal(resp)
				_ = sendEnvelope(agenthub.Envelope{
					Type:    agenthub.TypeInstallEngineResult,
					Payload: respRaw,
				})
				_ = sendEnvelope(a.buildHeartbeatEnvelope())
			}(instReq)

		case agenthub.TypeTestTunnel:
			var testReq agenthub.TestTunnelRequestPayload
			if err := json.Unmarshal(env.Payload, &testReq); err != nil {
				continue
			}
			go func(req agenthub.TestTunnelRequestPayload) {
				timeout := 4 * time.Second
				if req.TimeoutMs > 0 {
					timeout = time.Duration(req.TimeoutMs) * time.Millisecond
				}
				res := a.tunnelMgr.TestTunnel(ctx, req.TunnelID, timeout)
				respRaw, _ := json.Marshal(agenthub.TestTunnelResponsePayload{
					RequestID:      req.RequestID,
					TunnelID:       req.TunnelID,
					Reachable:      res.Reachable,
					TargetPortOpen: res.TargetPortOpen,
					LatencyMs:      res.LatencyMs,
					JitterMs:       res.JitterMs,
					PacketLoss:     res.PacketLoss,
					Error:          res.Error,
					Detail:         res.Detail,
					RequiredPorts:  res.RequiredPorts,
				})
				_ = sendEnvelope(agenthub.Envelope{
					Type:    agenthub.TypeTestTunnelResult,
					Payload: respRaw,
				})
			}(testReq)

		case agenthub.TypeProbeNetwork:
			var netReq agenthub.ProbeNetworkRequestPayload
			if err := json.Unmarshal(env.Payload, &netReq); err != nil {
				continue
			}
			go func(req agenthub.ProbeNetworkRequestPayload) {
				res := netprobe.ProbeNetwork(ctx, req.Request)
				respRaw, _ := json.Marshal(agenthub.ProbeNetworkResponsePayload{
					RequestID: req.RequestID,
					Result:    res,
				})
				_ = sendEnvelope(agenthub.Envelope{
					Type:    agenthub.TypeProbeNetworkResult,
					Payload: respRaw,
				})
			}(netReq)

		case agenthub.TypeSelfUpdate:
			var upReq agenthub.SelfUpdatePayload
			if err := json.Unmarshal(env.Payload, &upReq); err != nil {
				continue
			}
			go a.handleSelfUpdate(ctx, upReq, sendEnvelope)

		case agenthub.TypeRestartEngine:
			var restReq agenthub.RestartEnginePayload
			_ = json.Unmarshal(env.Payload, &restReq)
			engineTarget := strings.ToLower(strings.TrimSpace(restReq.Engine))
			go func(seq int64, target string) {
				defer func() {
					if rec := recover(); rec != nil {
						a.recordError(fmt.Sprintf("restart engine panic recovered: %v", rec))
					}
				}()
				if target == "agent" {
					ackRaw, _ := json.Marshal(agenthub.SyncAckPayload{
						Version: seq,
						Success: true,
						Message: "mixel agent restarting",
					})
					_ = sendEnvelope(agenthub.Envelope{
						Type:    agenthub.TypeSyncAck,
						Seq:     seq,
						Payload: ackRaw,
					})
					time.Sleep(200 * time.Millisecond)
					a.Stop()
					if a.exitFn != nil {
						a.exitFn(0)
					}
					return
				}
				a.tunnelMgr.StopAll()
				if err := a.tunnelMgr.LoadPersistedState(); err != nil {
					a.recordError("restart tunnel reload: " + err.Error())
				}
				a.tunnelMgr.ProbeNow(ctx)
				ackRaw, _ := json.Marshal(agenthub.SyncAckPayload{
					Version: seq,
					Success: true,
					Message: "tunnel engine restarted",
				})
				_ = sendEnvelope(agenthub.Envelope{
					Type:    agenthub.TypeSyncAck,
					Seq:     seq,
					Payload: ackRaw,
				})
				_ = sendEnvelope(a.buildHeartbeatEnvelope())
			}(env.Seq, engineTarget)
		}
	}
}

func (a *Agent) handleSelfUpdate(ctx context.Context, req agenthub.SelfUpdatePayload, sendEnvelope func(agenthub.Envelope) error) {
	a.updateMu.Lock()
	if a.updating {
		a.updateMu.Unlock()
		return
	}
	a.updating = true
	a.updateMu.Unlock()
	defer func() {
		a.updateMu.Lock()
		a.updating = false
		a.updateMu.Unlock()
	}()

	reportStatus := func(status, msg string) {
		payload := agenthub.UpdateStatusPayload{
			Status:        status,
			TargetVersion: req.TargetVersion,
			Message:       msg,
			UpdatedAtUnix: time.Now().UTC().Unix(),
		}
		a.updateMu.Lock()
		a.updateStatus = &payload
		a.updateMu.Unlock()
		raw, _ := json.Marshal(payload)
		_ = sendEnvelope(agenthub.Envelope{
			Type:    agenthub.TypeUpdateStatus,
			Payload: raw,
		})
	}

	masterArtifactURL := a.resolveMasterArtifactURL("mixel", req.TargetVersion, req.MasterArtifactURL)
	var masterClient *http.Client
	if masterArtifactURL != "" && a.tlsConfig != nil {
		masterClient = selfupdate.NewStreamingHTTPClient(a.tlsConfig)
	}

	err := selfupdate.ApplyUpdate(ctx, selfupdate.UpdateOptions{
		BinaryName:        "mixel",
		TargetVersion:     req.TargetVersion,
		ExpectedSHA256:    req.ExpectedSHA256,
		MenuScriptPath:    "/usr/local/bin/mixel",
		ReleaseBaseURL:    a.releaseBaseURL,
		MasterArtifactURL: masterArtifactURL,
		MasterHTTPClient:  masterClient,
		OnStatus:          reportStatus,
	})
	if err != nil {
		a.recordError("self-update: " + err.Error())
		return
	}
	time.Sleep(250 * time.Millisecond)
	a.Stop()
	if a.exitFn != nil {
		a.exitFn(0)
	}
}

func (a *Agent) resolveMasterArtifactURL(binaryName, targetVersion, providedPath string) string {
	p := strings.TrimSpace(providedPath)
	if strings.HasPrefix(p, "https://") || strings.HasPrefix(p, "http://") {
		return p
	}
	if a.cfg == nil || strings.TrimSpace(a.cfg.MasterHost) == "" || a.cfg.ControlPort <= 0 {
		return ""
	}
	base := fmt.Sprintf("https://%s", net.JoinHostPort(strings.TrimSpace(a.cfg.MasterHost), fmt.Sprintf("%d", a.cfg.ControlPort)))
	if p != "" {
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		return base + p
	}
	mappedArch, err := selfupdate.MapArch(runtime.GOARCH)
	if err != nil {
		mappedArch = "amd64"
	}
	return fmt.Sprintf("%s/agent/artifacts/%s/%s/%s", base, binaryName, strings.TrimSpace(targetVersion), mappedArch)
}

func (a *Agent) buildHeartbeatEnvelope() agenthub.Envelope {
	snap := a.telemetry.Sample()
	tunStats := a.tunnelMgr.CollectTelemetry()
	a.updateMu.Lock()
	var upSt *agenthub.UpdateStatusPayload
	if a.updateStatus != nil {
		cp := *a.updateStatus
		upSt = &cp
	}
	a.updateMu.Unlock()

	hb := agenthub.HeartbeatPayload{
		AgentVersion:      AgentVersion,
		AgentArch:         runtime.GOARCH,
		CPUUsage:          snap.CPUUsage,
		RAMUsage:          snap.RAMUsage,
		DiskUsage:         snap.DiskUsage,
		NetRxRate:         snap.NetRxRate,
		NetTxRate:         snap.NetTxRate,
		ActiveConnections: a.tunnelMgr.ActiveCount(),
		TCPConnections:    snap.TCPConnections + int(a.tunnelMgr.TotalActiveConns()),
		UDPConnections:    snap.UDPConnections,
		EngineStatus: models.NodeEngineStatus{
			UptimeSec:     snap.UptimeSec,
			TunnelEngines: a.tunnelMgr.DetectEngines(),
		},
		UpdateStatus: upSt,
		TunnelStats:  tunStats,
		Errors:       a.drainErrors(),
	}
	raw, _ := json.Marshal(hb)
	return agenthub.Envelope{
		Type:    agenthub.TypeHeartbeatTelemetry,
		Payload: raw,
	}
}

func (a *Agent) recordError(msg string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.recentErrs = append(a.recentErrs, msg)
	if len(a.recentErrs) > 20 {
		a.recentErrs = a.recentErrs[len(a.recentErrs)-20:]
	}
}

func (a *Agent) drainErrors() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]string, len(a.recentErrs))
	copy(out, a.recentErrs)
	a.recentErrs = nil
	return out
}

func QueryStatus(dataDir string) (*StatusReport, error) {
	sockPath := filepath.Join(dataDir, "mixel.sock")
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", sockPath)
			},
		},
	}
	resp, err := client.Get("http://unix/status")
	if err != nil {
		return nil, fmt.Errorf("connect to mixel daemon socket (%s): %w", sockPath, err)
	}
	defer resp.Body.Close()

	var report StatusReport
	if err := json.NewDecoder(resp.Body).Decode(&report); err != nil {
		return nil, err
	}
	return &report, nil
}

func RunDoctor(dataDir string) []DoctorCheck {
	checks := make([]DoctorCheck, 0, 6)

	cfgRaw, err := os.ReadFile(filepath.Join(dataDir, "agent.json"))
	var cfg Config
	if err != nil {
		checks = append(checks, DoctorCheck{Name: "agent.json", OK: false, Detail: err.Error()})
	} else if uerr := json.Unmarshal(cfgRaw, &cfg); uerr != nil {
		checks = append(checks, DoctorCheck{Name: "agent.json", OK: false, Detail: uerr.Error()})
	} else {
		checks = append(checks, DoctorCheck{
			Name:   "agent.json",
			OK:     true,
			Detail: fmt.Sprintf("node_id=%d master=%s:%d", cfg.NodeID, cfg.MasterHost, cfg.ControlPort),
		})
	}

	certPEM, cerr := os.ReadFile(filepath.Join(dataDir, "agent.crt"))
	if cerr != nil {
		checks = append(checks, DoctorCheck{Name: "client_certificate", OK: false, Detail: cerr.Error()})
	} else {
		block, _ := pem.Decode(certPEM)
		if block == nil {
			checks = append(checks, DoctorCheck{Name: "client_certificate", OK: false, Detail: "invalid PEM"})
		} else if cert, perr := x509.ParseCertificate(block.Bytes); perr != nil {
			checks = append(checks, DoctorCheck{Name: "client_certificate", OK: false, Detail: perr.Error()})
		} else {
			now := time.Now().UTC()
			valid := now.After(cert.NotBefore) && now.Before(cert.NotAfter)
			role := pki.ExtractAgentRole(cert)
			checks = append(checks, DoctorCheck{
				Name:   "client_certificate",
				OK:     valid && role == "mixel",
				Detail: fmt.Sprintf("role=%s expires=%s", role, cert.NotAfter.Format(time.RFC3339)),
			})
		}
	}

	if cfg.MasterHost != "" && cfg.ControlPort > 0 {
		caPEM, caErr := os.ReadFile(filepath.Join(dataDir, "ca.crt"))
		keyPEM, keyErr := os.ReadFile(filepath.Join(dataDir, "agent.key"))
		if caErr == nil && cerr == nil && keyErr == nil {
			tlsCfg, tErr := pki.ClientTLSConfig(caPEM, certPEM, keyPEM, cfg.ServerName)
			if tErr != nil {
				checks = append(checks, DoctorCheck{Name: "master_mtls", OK: false, Detail: tErr.Error()})
			} else {
				addr := net.JoinHostPort(cfg.MasterHost, fmt.Sprintf("%d", cfg.ControlPort))
				dialer := &net.Dialer{Timeout: 4 * time.Second}
				conn, dErr := tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
				if dErr != nil {
					checks = append(checks, DoctorCheck{Name: "master_mtls", OK: false, Detail: dErr.Error()})
				} else {
					_ = conn.Close()
					checks = append(checks, DoctorCheck{Name: "master_mtls", OK: true, Detail: "TLS 1.3 mTLS handshake OK -> " + addr})
				}
			}
		} else {
			checks = append(checks, DoctorCheck{Name: "master_mtls", OK: false, Detail: "missing key/cert files"})
		}
	}

	if report, sErr := QueryStatus(dataDir); sErr != nil {
		checks = append(checks, DoctorCheck{Name: "daemon_socket", OK: false, Detail: sErr.Error()})
	} else {
		checks = append(checks, DoctorCheck{
			Name:   "daemon_socket",
			OK:     report.Running,
			Detail: fmt.Sprintf("connected=%v active_tunnels=%d", report.Connected, len(report.Tunnels)),
		})
	}

	if runtime.GOOS == "linux" {
		rmem := strings.TrimSpace(readFileText("/proc/sys/net/core/rmem_max"))
		wmem := strings.TrimSpace(readFileText("/proc/sys/net/core/wmem_max"))
		checks = append(checks, DoctorCheck{
			Name:   "kernel_socket_buffers",
			OK:     rmem != "" && wmem != "",
			Detail: fmt.Sprintf("rmem_max=%s wmem_max=%s", rmem, wmem),
		})
	} else {
		checks = append(checks, DoctorCheck{
			Name:   "kernel_socket_buffers",
			OK:     true,
			Detail: "non-linux host (" + runtime.GOOS + ")",
		})
	}

	return checks
}

func readFileText(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}
