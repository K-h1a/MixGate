package nodeagent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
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
	"mixgate/internal/nodeagent/classicvpn"
	"mixgate/internal/nodeagent/mtproto"
	"mixgate/internal/nodeagent/telemetry"
	"mixgate/internal/nodeagent/wg"
	"mixgate/internal/nodeagent/xray"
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

	keyPEM, csrPEM, err := pki.GenerateClientKeyAndCSR("node_mix", pki.DefaultRSAKeyBits)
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

	wgMgr      *wg.Manager
	xrayMgr    *xray.Manager
	mtMgr      *mtproto.Manager
	classicMgr *classicvpn.Manager
	tunnelMgr  *tunnelengine.Manager
	telemetry  *telemetry.Collector
	errMu          sync.Mutex
	recentErrs     []string
	activeInbounds int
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

	xrayMgr := xray.NewManager(dataDir, xray.StealthBinaryPath(xray.DefaultStealthAlias), 10085)
	tunMgr := tunnelengine.NewManager(dataDir)
	if cfg.ControlPort > 0 {
		tunMgr.SetReservedPorts(cfg.ControlPort)
	}
	if strings.TrimSpace(cfg.MasterHost) != "" && cfg.ControlPort > 0 {
		masterControlBase := fmt.Sprintf("https://%s", net.JoinHostPort(strings.TrimSpace(cfg.MasterHost), fmt.Sprintf("%d", cfg.ControlPort)))
		xrayMgr.SetMasterRelay(masterControlBase, tlsCfg)
		tunMgr.SetMasterRelay(masterControlBase, tlsCfg)
	}

	return &Agent{
		dataDir:        dataDir,
		cfg:            &cfg,
		tlsConfig:      tlsCfg,
		wgMgr:          wg.NewManager(nil),
		xrayMgr:        xrayMgr,
		mtMgr:          mtproto.NewManager(),
		classicMgr:     classicvpn.NewManager(dataDir, nil),
		tunnelMgr:      tunMgr,
		telemetry:      telemetry.NewCollector(),
		releaseBaseURL: selfupdate.DefaultReleaseBaseURL,
		exitFn:         os.Exit,
	}, nil
}

func (a *Agent) Run(ctx context.Context) error {
	go func() {
		if _, err := xray.EnsureBinary(ctx, ""); err != nil {
			log.Printf("node_mix startup engine check warning: %v", err)
		}
	}()
	a.loadAndApplyPersistedState()
	if err := a.tunnelMgr.LoadPersistedState(); err != nil {
		log.Printf("graceful degradation local tunnel state warning: %v", err)
	}

	backoff := 2 * time.Second
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err := a.connectAndServe(ctx)
		if err != nil && ctx.Err() == nil {
			log.Printf("node_mix control connection closed: %v (reconnecting in %s)", err, backoff)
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
	a.wgMgr.StopAll()
	a.xrayMgr.StopAll()
	a.mtMgr.StopAll()
	a.classicMgr.StopAll()
	a.tunnelMgr.StopAll()
}

func (a *Agent) ApplySyncState(state agenthub.SyncStatePayload) (retErr error) {
	defer func() {
		if rec := recover(); rec != nil {
			msg := fmt.Sprintf("sync state panic recovered: %v", rec)
			a.recordError(msg)
			retErr = errors.New(msg)
		}
	}()
	raw, err := json.MarshalIndent(state, "", "  ")
	if err == nil {
		statePath := filepath.Join(a.dataDir, "state.json")
		tmpPath := statePath + ".tmp"
		if wErr := os.WriteFile(tmpPath, raw, 0o600); wErr == nil {
			_ = os.Rename(tmpPath, statePath)
		}
	}

	enabledInbounds := 0
	for _, inb := range state.Inbounds {
		if inb.Enabled {
			enabledInbounds++
		}
	}
	a.errMu.Lock()
	a.activeInbounds = enabledInbounds
	a.errMu.Unlock()

	var errs []string
	if err := a.wgMgr.Reconcile(state.Inbounds); err != nil {
		errs = append(errs, "kernel_wg: "+err.Error())
	}
	if err := a.wgMgr.ReconcilePBR(state.Inbounds, state.RoutingRules); err != nil {
		errs = append(errs, "kernel_wg_pbr: "+err.Error())
	}
	antiBan := state.AntiBan
	if antiBan == nil {
		antiBan = &agenthub.AntiBanPolicy{
			BlockPrivate:    true,
			BlockBitTorrent: true,
			BlockAbusePorts: true,
		}
	}
	if err := a.xrayMgr.ReconcileStateWithPolicy(state.Inbounds, state.Outbounds, state.RoutingRules, state.EngineAlias, antiBan); err != nil {
		errs = append(errs, "xray: "+err.Error())
	}
	if err := a.mtMgr.Reconcile(state.Inbounds); err != nil {
		errs = append(errs, "mtproto: "+err.Error())
	}
	if err := a.classicMgr.Reconcile(state.Inbounds); err != nil {
		errs = append(errs, "classic_vpn: "+err.Error())
	}

	if len(errs) > 0 {
		for _, e := range errs {
			a.recordError(e)
		}
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (a *Agent) loadAndApplyPersistedState() {
	raw, err := os.ReadFile(filepath.Join(a.dataDir, "state.json"))
	if err != nil {
		return
	}
	var state agenthub.SyncStatePayload
	if err := json.Unmarshal(raw, &state); err != nil {
		return
	}
	if err := a.ApplySyncState(state); err != nil {
		log.Printf("graceful degradation local state apply warning: %v", err)
	}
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
		if env.Type == agenthub.TypeSyncState {
			var state agenthub.SyncStatePayload
			if err := json.Unmarshal(env.Payload, &state); err != nil {
				continue
			}
			if mv := strings.TrimSpace(state.MasterVersion); mv != "" {
				_ = os.WriteFile(filepath.Join(a.dataDir, "master_version"), []byte(mv+"\n"), 0o644)
			}
			applyErr := a.ApplySyncState(state)
			ack := agenthub.SyncAckPayload{
				Version: state.Version,
				Success: applyErr == nil,
			}
			if applyErr != nil {
				ack.Message = applyErr.Error()
			}
			ackRaw, _ := json.Marshal(ack)
			_ = sendEnvelope(agenthub.Envelope{
				Type:    agenthub.TypeSyncAck,
				Seq:     state.Version,
				Payload: ackRaw,
			})
		} else if env.Type == agenthub.TypeProbeReality {
			var probeReq agenthub.ProbeRealityRequestPayload
			if err := json.Unmarshal(env.Payload, &probeReq); err != nil {
				continue
			}
			go func(req agenthub.ProbeRealityRequestPayload) {
				timeout := 3 * time.Second
				if req.TimeoutMs > 0 {
					timeout = time.Duration(req.TimeoutMs) * time.Millisecond
				}
				results := netprobe.ProbeRealityTargets(ctx, req.Targets, netprobe.ProbeOptions{
					Xver:    req.Xver,
					Timeout: timeout,
				})
				respRaw, _ := json.Marshal(agenthub.ProbeRealityResponsePayload{
					RequestID: req.RequestID,
					Results:   results,
				})
				_ = sendEnvelope(agenthub.Envelope{
					Type:    agenthub.TypeProbeRealityResult,
					Payload: respRaw,
				})
			}(probeReq)
		} else if env.Type == agenthub.TypeSyncTunnels {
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
				_ = sendEnvelope(a.buildHeartbeatEnvelope())
			})
		} else if env.Type == agenthub.TypeInstallEngine {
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
		} else if env.Type == agenthub.TypeProbeNetwork {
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
		} else if env.Type == agenthub.TypeTestOutbound {
			var testReq agenthub.TestOutboundRequestPayload
			if err := json.Unmarshal(env.Payload, &testReq); err != nil {
				continue
			}
			go func(req agenthub.TestOutboundRequestPayload) {
				timeout := 4 * time.Second
				if req.TimeoutMs > 0 {
					timeout = time.Duration(req.TimeoutMs) * time.Millisecond
				}
				res := netprobe.ProbeOutboundEndpoint(ctx, req.Protocol, req.Endpoint, timeout)
				respRaw, _ := json.Marshal(agenthub.TestOutboundResponsePayload{
					RequestID: req.RequestID,
					Reachable: res.Reachable,
					PingMs:    res.PingMs,
					Error:     res.Error,
				})
				_ = sendEnvelope(agenthub.Envelope{
					Type:    agenthub.TypeTestOutboundResult,
					Payload: respRaw,
				})
			}(testReq)
		} else if env.Type == agenthub.TypeSelfUpdate {
			var upReq agenthub.SelfUpdatePayload
			if err := json.Unmarshal(env.Payload, &upReq); err != nil {
				continue
			}
			go a.handleSelfUpdate(ctx, upReq, sendEnvelope)
		} else if env.Type == agenthub.TypeRestartEngine {
			var restartReq agenthub.RestartEnginePayload
			_ = json.Unmarshal(env.Payload, &restartReq)
			go func(seq int64, eng string) {
				if eng == "" || eng == "all" || eng == "xray" {
					a.xrayMgr.ForceRestart()
				}
				if eng == "" || eng == "all" || eng == "tunnels" {
					a.tunnelMgr.StopAll()
					_ = a.tunnelMgr.LoadPersistedState()
				}
				a.loadAndApplyPersistedState()
				ackRaw, _ := json.Marshal(agenthub.SyncAckPayload{
					Version: seq,
					Success: true,
					Message: "engine restarted",
				})
				_ = sendEnvelope(agenthub.Envelope{
					Type:    agenthub.TypeSyncAck,
					Seq:     seq,
					Payload: ackRaw,
				})
			}(env.Seq, restartReq.Engine)
		} else if env.Type == agenthub.TypeSetXrayVersion {
			var xrayReq agenthub.SetXrayVersionPayload
			if err := json.Unmarshal(env.Payload, &xrayReq); err != nil {
				continue
			}
			go func(seq int64, targetVer, masterArtifactURL string) {
				verCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
				defer cancel()
				installedVer, err := a.xrayMgr.InstallVersionWithRelay(verCtx, targetVer, masterArtifactURL)
				ack := agenthub.SyncAckPayload{
					Version: seq,
					Success: err == nil,
				}
				if err != nil {
					ack.Message = "set xray version failed: " + err.Error()
					a.recordError(ack.Message)
				} else {
					a.loadAndApplyPersistedState()
					ack.Message = "xray updated to " + installedVer
				}
				ackRaw, _ := json.Marshal(ack)
				_ = sendEnvelope(agenthub.Envelope{
					Type:    agenthub.TypeSyncAck,
					Seq:     seq,
					Payload: ackRaw,
				})
				_ = sendEnvelope(a.buildHeartbeatEnvelope())
			}(env.Seq, xrayReq.Version, xrayReq.MasterArtifactURL)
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

	masterArtifactURL := a.resolveMasterArtifactURL("node_mix", req.TargetVersion, req.MasterArtifactURL)
	var masterClient *http.Client
	if masterArtifactURL != "" && a.tlsConfig != nil {
		masterClient = selfupdate.NewStreamingHTTPClient(a.tlsConfig)
	}

	err := selfupdate.ApplyUpdate(ctx, selfupdate.UpdateOptions{
		BinaryName:        "node_mix",
		TargetVersion:     req.TargetVersion,
		ExpectedSHA256:    req.ExpectedSHA256,
		MenuScriptPath:    "/usr/local/bin/node_mix",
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
	wgStats, flaps := a.wgMgr.CollectStats()
	xrayStats := a.xrayMgr.CollectStats()
	mtStats := a.mtMgr.CollectStats()
	allStats := append(append(wgStats, xrayStats...), mtStats...)

	activeConns := a.mtMgr.ActiveConnections()
	onlineClients := make(map[int64]struct{})
	for _, s := range allStats {
		if s.Online {
			if s.ClientID > 0 {
				onlineClients[s.ClientID] = struct{}{}
			} else {
				activeConns++
			}
		}
	}
	activeConns += len(onlineClients)

	xraySt := a.xrayMgr.Status()
	xrayVer := a.xrayMgr.BinaryVersion()
	wgSt := a.wgMgr.Status()
	a.errMu.Lock()
	activeInbounds := a.activeInbounds
	a.errMu.Unlock()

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
		ActiveConnections: activeConns,
		TCPConnections:    snap.TCPConnections,
		UDPConnections:    snap.UDPConnections,
		EngineStatus: models.NodeEngineStatus{
			XrayRunning:    xraySt.Running,
			XrayVersion:    xrayVer,
			XrayError:      xraySt.LastError,
			XrayInbounds:   xraySt.ActiveInbounds,
			WGRunning:      wgSt.Running,
			WGInterfaces:   wgSt.Interfaces,
			WGPeers:        wgSt.Peers,
			WGError:        wgSt.LastError,
			MTProtoRunning: a.mtMgr.IsRunning(),
			MTProtoError:   a.mtMgr.LastError(),
			ActiveInbounds: activeInbounds,
			UptimeSec:      snap.UptimeSec,
			TunnelEngines:  a.tunnelMgr.DetectEngines(),
		},
		UpdateStatus:   upSt,
		PeerStats:      allStats,
		TunnelStats:    a.tunnelMgr.CollectTelemetry(),
		FlappingEvents: flaps,
		Errors:         a.drainErrors(),
	}
	raw, _ := json.Marshal(hb)
	return agenthub.Envelope{
		Type:    agenthub.TypeHeartbeatTelemetry,
		Payload: raw,
	}
}

func (a *Agent) recordError(msg string) {
	a.errMu.Lock()
	defer a.errMu.Unlock()
	a.recentErrs = append(a.recentErrs, msg)
	if len(a.recentErrs) > 20 {
		a.recentErrs = a.recentErrs[len(a.recentErrs)-20:]
	}
}

func (a *Agent) drainErrors() []string {
	a.errMu.Lock()
	defer a.errMu.Unlock()
	out := make([]string, len(a.recentErrs))
	copy(out, a.recentErrs)
	a.recentErrs = nil
	return out
}
