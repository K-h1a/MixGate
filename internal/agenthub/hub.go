package agenthub

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"mixgate/internal/database"
	"mixgate/internal/events"
	"mixgate/internal/models"
	"mixgate/internal/netprobe"
	"mixgate/internal/pki"
	"mixgate/internal/selfupdate"
	"mixgate/internal/version"
)

type agentConn struct {
	nodeID int64
	role   string
	arch   string
	ws     *websocket.Conn
	mu     sync.Mutex
}

type checksumCacheEntry struct {
	sums      map[string]string
	fetchedAt time.Time
}

type nodeUpdateTracker struct {
	targetVersion string
	attempts      int
	lastAttemptAt time.Time
	status        UpdateStatusPayload
}

func (a *agentConn) send(env Envelope) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	_ = a.ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return a.ws.WriteJSON(env)
}

func (a *agentConn) close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	_ = a.ws.Close()
}

type nodeLiveMetric struct {
	RxRate         int64
	TxRate         int64
	TCPConnections int
	UDPConnections int
	OnlineClients  int
	UpdatedAt      time.Time
}

type Hub struct {
	store    *database.Store
	ca       *pki.CA
	events   *events.Bus
	upgrader websocket.Upgrader

	mu    sync.RWMutex
	conns map[int64]*agentConn

	metricsMu   sync.RWMutex
	nodeMetrics map[int64]nodeLiveMetric
	metricsRing []models.TrafficPoint

	clientOnlineMu     sync.RWMutex
	clientOnlineByNode map[int64]map[int64]clientNodeOnlineEntry

	probeMu              sync.Mutex
	probeWaiters         map[string]chan ProbeRealityResponsePayload
	outboundWaiters      map[string]chan TestOutboundResponsePayload
	networkWaiters       map[string]chan ProbeNetworkResponsePayload
	tunnelTestWaiters    map[string]chan TestTunnelResponsePayload
	engineInstallWaiters map[string]chan InstallEngineResponsePayload

	srv            *http.Server
	staleTimeout   time.Duration
	monitorStopCh  chan struct{}
	monitorStopped chan struct{}

	updateMu       sync.Mutex
	releaseBaseURL string
	masterVersion  string
	httpClient     *http.Client
	checksumCache  map[string]checksumCacheEntry
	updateTrackers map[int64]*nodeUpdateTracker
	artifactCache  *ArtifactCache
}

func NewHub(store *database.Store, ca *pki.CA) *Hub {
	return &Hub{
		store: store,
		ca:    ca,
		upgrader: websocket.Upgrader{
			ReadBufferSize:  64 * 1024,
			WriteBufferSize: 64 * 1024,
			CheckOrigin:     func(r *http.Request) bool { return true },
		},
		conns:                make(map[int64]*agentConn),
		nodeMetrics:          make(map[int64]nodeLiveMetric),
		metricsRing:          make([]models.TrafficPoint, 0, 60),
		clientOnlineByNode:   make(map[int64]map[int64]clientNodeOnlineEntry),
		probeWaiters:         make(map[string]chan ProbeRealityResponsePayload),
		outboundWaiters:      make(map[string]chan TestOutboundResponsePayload),
		networkWaiters:       make(map[string]chan ProbeNetworkResponsePayload),
		tunnelTestWaiters:    make(map[string]chan TestTunnelResponsePayload),
		engineInstallWaiters: make(map[string]chan InstallEngineResponsePayload),
		staleTimeout:      30 * time.Second,
		monitorStopCh:     make(chan struct{}),
		monitorStopped:    make(chan struct{}),
		releaseBaseURL:    selfupdate.DefaultReleaseBaseURL,
		httpClient:        selfupdate.NewStreamingHTTPClient(nil),
		checksumCache:     make(map[string]checksumCacheEntry),
		updateTrackers:    make(map[int64]*nodeUpdateTracker),
		artifactCache:     NewArtifactCache(DefaultArtifactCacheDir),
	}
}

func (h *Hub) SetReleaseBaseURL(baseURL string) {
	h.updateMu.Lock()
	defer h.updateMu.Unlock()
	if strings.TrimSpace(baseURL) == "" {
		h.releaseBaseURL = selfupdate.DefaultReleaseBaseURL
	} else {
		h.releaseBaseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	}
	h.checksumCache = make(map[string]checksumCacheEntry)
}

func (h *Hub) SetMasterVersion(ver string) {
	h.updateMu.Lock()
	defer h.updateMu.Unlock()
	h.masterVersion = strings.TrimSpace(ver)
}

func (h *Hub) getMasterVersion() string {
	h.updateMu.Lock()
	defer h.updateMu.Unlock()
	if h.masterVersion != "" {
		return h.masterVersion
	}
	return version.Version
}

func (h *Hub) GetNodeUpdateState(nodeID int64) UpdateStatusPayload {
	h.updateMu.Lock()
	defer h.updateMu.Unlock()
	if tr, ok := h.updateTrackers[nodeID]; ok && tr != nil {
		return tr.status
	}
	return UpdateStatusPayload{}
}

func (h *Hub) EnrichNodesWithUpdateState(nodes []models.Node) {
	h.updateMu.Lock()
	defer h.updateMu.Unlock()
	for i := range nodes {
		if tr, ok := h.updateTrackers[nodes[i].ID]; ok && tr != nil && tr.status.Status != "" && tr.status.Status != selfupdate.StatusIdle {
			nodes[i].UpdateStatus = tr.status.Status
			nodes[i].UpdateTargetVersion = tr.status.TargetVersion
			nodes[i].UpdateMessage = tr.status.Message
		}
	}
}

func (h *Hub) PushSyncStateAll(ctx context.Context) {
	h.mu.RLock()
	ids := make([]int64, 0, len(h.conns))
	for id, c := range h.conns {
		if c != nil && c.role != models.NodeRoleMixel {
			ids = append(ids, id)
		}
	}
	h.mu.RUnlock()
	for _, id := range ids {
		_ = h.PushSyncState(ctx, id)
	}
}

func (h *Hub) RestartNodeEngine(ctx context.Context, nodeID int64, engine string) error {
	h.mu.RLock()
	c, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok || c == nil {
		return errors.New("node is not connected")
	}
	if strings.TrimSpace(engine) == "" {
		engine = "all"
	}
	raw, err := json.Marshal(RestartEnginePayload{Engine: strings.TrimSpace(engine)})
	if err != nil {
		return err
	}
	return c.send(Envelope{
		Type:    TypeRestartEngine,
		Seq:     time.Now().UTC().UnixNano(),
		Payload: raw,
	})
}

func (h *Hub) SetNodeXrayVersion(ctx context.Context, nodeID int64, targetVersion string) error {
	h.mu.RLock()
	c, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok || c == nil {
		return errors.New("node is not connected")
	}
	if c.role == models.NodeRoleMixel {
		return errors.New("xray version control is only supported on node_mix VPN nodes")
	}
	ver := strings.TrimSpace(targetVersion)
	if ver == "" {
		ver = "latest"
	}
	arch := c.arch
	if arch == "" {
		arch = "amd64"
	}
	mappedArch, aErr := selfupdate.MapArch(arch)
	if aErr != nil {
		mappedArch = "amd64"
	}
	raw, err := json.Marshal(SetXrayVersionPayload{
		Version:           ver,
		MasterArtifactURL: fmt.Sprintf("/agent/artifacts/xray/%s/%s", ver, mappedArch),
	})
	if err != nil {
		return err
	}
	return c.send(Envelope{
		Type:    TypeSetXrayVersion,
		Seq:     time.Now().UTC().UnixNano(),
		Payload: raw,
	})
}

func (h *Hub) SetAllNodesXrayVersion(ctx context.Context, targetVersion string) (triggered []int64, skipped []int64, errs map[int64]string) {
	triggered = make([]int64, 0)
	skipped = make([]int64, 0)
	errs = make(map[int64]string)
	nodes, err := h.store.ListNodes(ctx)
	if err != nil {
		return triggered, skipped, errs
	}
	for _, n := range nodes {
		if n.NodeRole == models.NodeRoleMixel || !h.IsNodeConnected(n.ID) {
			skipped = append(skipped, n.ID)
			continue
		}
		if sErr := h.SetNodeXrayVersion(ctx, n.ID, targetVersion); sErr != nil {
			errs[n.ID] = sErr.Error()
		} else {
			triggered = append(triggered, n.ID)
		}
	}
	return triggered, skipped, errs
}

func (h *Hub) fetchChecksumsCached(ctx context.Context, targetVersion string) (map[string]string, error) {
	h.updateMu.Lock()
	baseURL := h.releaseBaseURL
	client := h.httpClient
	if entry, ok := h.checksumCache[targetVersion]; ok && time.Since(entry.fetchedAt) < 10*time.Minute && len(entry.sums) > 0 {
		sums := entry.sums
		h.updateMu.Unlock()
		return sums, nil
	}
	h.updateMu.Unlock()

	sums, err := selfupdate.FetchChecksums(ctx, client, baseURL, targetVersion)
	if err != nil {
		return nil, err
	}
	h.updateMu.Lock()
	h.checksumCache[targetVersion] = checksumCacheEntry{sums: sums, fetchedAt: time.Now()}
	h.updateMu.Unlock()
	return sums, nil
}

func (h *Hub) TriggerNodeUpdate(ctx context.Context, nodeID int64, force bool) error {
	targetVersion := h.getMasterVersion()
	if !selfupdate.IsReleaseVersion(targetVersion) {
		return fmt.Errorf("master is running non-release version %q; self-update requires a release tag", targetVersion)
	}

	h.mu.RLock()
	c, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok || c == nil {
		return errors.New("node is not connected")
	}

	node, err := h.store.GetNodeByID(ctx, nodeID)
	if err != nil {
		return err
	}
	if !force && strings.TrimSpace(node.AgentVersion) == targetVersion {
		return nil
	}

	binaryName := node.NodeRole
	if binaryName != models.NodeRoleMixel {
		binaryName = models.NodeRoleMix
	}
	arch := c.arch
	if arch == "" {
		arch = "amd64"
	}
	assetName, err := selfupdate.BinaryAssetName(binaryName, arch)
	if err != nil {
		return err
	}

	sums, err := h.fetchChecksumsCached(ctx, targetVersion)
	if err != nil {
		return fmt.Errorf("fetch release checksums for %s: %w", targetVersion, err)
	}
	expectedSHA, ok := sums[assetName]
	if !ok || expectedSHA == "" {
		return fmt.Errorf("checksum missing for %s in release %s", assetName, targetVersion)
	}

	mappedArch, err := selfupdate.MapArch(arch)
	if err != nil {
		mappedArch = "amd64"
	}
	raw, err := json.Marshal(SelfUpdatePayload{
		TargetVersion:     targetVersion,
		ExpectedSHA256:    expectedSHA,
		MasterArtifactURL: fmt.Sprintf("/agent/artifacts/%s/%s/%s", binaryName, targetVersion, mappedArch),
		Force:             force,
	})
	if err != nil {
		return err
	}

	h.updateMu.Lock()
	tr := h.updateTrackers[nodeID]
	if tr == nil || tr.targetVersion != targetVersion {
		tr = &nodeUpdateTracker{targetVersion: targetVersion}
		h.updateTrackers[nodeID] = tr
	}
	if force {
		tr.attempts = 0
	}
	tr.attempts++
	tr.lastAttemptAt = time.Now()
	tr.status = UpdateStatusPayload{
		Status:        selfupdate.StatusDownloading,
		TargetVersion: targetVersion,
		Message:       "dispatched self-update to agent",
		UpdatedAtUnix: time.Now().UTC().Unix(),
	}
	h.updateMu.Unlock()

	if err := c.send(Envelope{
		Type:    TypeSelfUpdate,
		Seq:     time.Now().UTC().UnixNano(),
		Payload: raw,
	}); err != nil {
		h.updateMu.Lock()
		if cur := h.updateTrackers[nodeID]; cur != nil {
			cur.status = UpdateStatusPayload{
				Status:        selfupdate.StatusFailed,
				TargetVersion: targetVersion,
				Message:       err.Error(),
				UpdatedAtUnix: time.Now().UTC().Unix(),
			}
		}
		h.updateMu.Unlock()
		return err
	}
	return nil
}

func (h *Hub) TriggerUpdateAll(ctx context.Context) (triggered []int64, skipped []int64, errs map[int64]string) {
	triggered = make([]int64, 0)
	skipped = make([]int64, 0)
	errs = make(map[int64]string)

	targetVersion := h.getMasterVersion()
	nodes, err := h.store.ListNodes(ctx)
	if err != nil {
		return triggered, skipped, errs
	}
	for _, n := range nodes {
		if !h.IsNodeConnected(n.ID) || strings.TrimSpace(n.AgentVersion) == targetVersion {
			skipped = append(skipped, n.ID)
			continue
		}
		if uErr := h.TriggerNodeUpdate(ctx, n.ID, true); uErr != nil {
			errs[n.ID] = uErr.Error()
		} else {
			triggered = append(triggered, n.ID)
		}
	}
	return triggered, skipped, errs
}

func (h *Hub) maybeAutoUpdateNode(nodeID int64, agentVersion string) {
	targetVersion := h.getMasterVersion()
	if !selfupdate.IsReleaseVersion(targetVersion) {
		return
	}
	av := strings.TrimSpace(agentVersion)
	if av == "" || av == targetVersion || strings.Contains(strings.ToLower(av), "-test") {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if strings.EqualFold(h.store.GetSettingOrDefault(ctx, "auto_update_agents", "true"), "false") {
		return
	}

	h.updateMu.Lock()
	tr := h.updateTrackers[nodeID]
	if tr != nil && tr.targetVersion == targetVersion {
		if tr.status.Status == selfupdate.StatusDownloading || tr.status.Status == selfupdate.StatusVerifying || tr.status.Status == selfupdate.StatusRestarting {
			h.updateMu.Unlock()
			return
		}
		if tr.attempts >= 3 {
			h.updateMu.Unlock()
			return
		}
		backoff := time.Duration(tr.attempts) * 30 * time.Second
		if backoff < 30*time.Second {
			backoff = 30 * time.Second
		}
		if time.Since(tr.lastAttemptAt) < backoff {
			h.updateMu.Unlock()
			return
		}
	}
	h.updateMu.Unlock()

	if err := h.TriggerNodeUpdate(ctx, nodeID, false); err != nil {
		h.updateMu.Lock()
		cur := h.updateTrackers[nodeID]
		if cur == nil || cur.targetVersion != targetVersion {
			cur = &nodeUpdateTracker{targetVersion: targetVersion}
			h.updateTrackers[nodeID] = cur
		}
		cur.attempts++
		cur.lastAttemptAt = time.Now()
		h.updateMu.Unlock()
	}
}

func (h *Hub) SetEventBus(bus *events.Bus) {
	h.events = bus
}

func (h *Hub) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/agent/ws", h.handleAgentWS)
	mux.HandleFunc("/agent/version", h.handleAgentVersion)
	mux.HandleFunc("GET /agent/artifacts/{kind}/{version}/{arch}", h.handleAgentArtifact)
	return mux
}

func (h *Hub) handleAgentVersion(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		http.Error(w, "client certificate required", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"version": version.Version,
	})
}

func (h *Hub) Start(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen mTLS control plane: %w", err)
	}
	tlsLn := tls.NewListener(ln, h.ca.ServerTLSConfig())
	h.srv = &http.Server{
		Handler:           h.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go h.monitorStaleNodes()
	return h.srv.Serve(tlsLn)
}

func (h *Hub) Shutdown(ctx context.Context) error {
	select {
	case <-h.monitorStopCh:
	default:
		close(h.monitorStopCh)
	}

	h.mu.Lock()
	for id, c := range h.conns {
		c.close()
		delete(h.conns, id)
	}
	h.mu.Unlock()

	if h.srv != nil {
		return h.srv.Shutdown(ctx)
	}
	return nil
}

func (h *Hub) IsNodeConnected(nodeID int64) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	_, ok := h.conns[nodeID]
	return ok
}

func (h *Hub) DisconnectNode(nodeID int64) {
	h.mu.Lock()
	c, ok := h.conns[nodeID]
	if ok {
		delete(h.conns, nodeID)
	}
	h.mu.Unlock()
	if ok && c != nil {
		c.close()
	}
}

func (h *Hub) ProbeRealityOnNode(ctx context.Context, nodeID int64, targets []string, xver int, timeoutMs int) ([]netprobe.RealityProbeResult, error) {
	h.mu.RLock()
	c, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok || c == nil {
		return nil, errors.New("node is not connected")
	}

	reqID := uuid.NewString()
	ch := make(chan ProbeRealityResponsePayload, 1)
	h.probeMu.Lock()
	h.probeWaiters[reqID] = ch
	h.probeMu.Unlock()
	defer func() {
		h.probeMu.Lock()
		delete(h.probeWaiters, reqID)
		h.probeMu.Unlock()
	}()

	payload := ProbeRealityRequestPayload{
		RequestID: reqID,
		Targets:   targets,
		Xver:      xver,
		TimeoutMs: timeoutMs,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	if err := c.send(Envelope{
		Type:    TypeProbeReality,
		Payload: raw,
	}); err != nil {
		return nil, err
	}

	waitTimeout := 12 * time.Second
	if timeoutMs > 0 {
		cand := time.Duration(timeoutMs)*time.Millisecond + 6*time.Second
		if cand > waitTimeout {
			waitTimeout = cand
		}
	}
	timer := time.NewTimer(waitTimeout)
	defer timer.Stop()

	select {
	case resp := <-ch:
		if resp.Error != "" {
			return nil, errors.New(resp.Error)
		}
		return resp.Results, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, errors.New("node probe timed out")
	}
}

func (h *Hub) TestOutboundOnNode(ctx context.Context, nodeID, outboundID int64, protocol, endpoint string, timeoutMs int) (netprobe.OutboundProbeResult, error) {
	h.mu.RLock()
	c, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok || c == nil {
		return netprobe.OutboundProbeResult{}, errors.New("node is not connected")
	}

	reqID := uuid.NewString()
	ch := make(chan TestOutboundResponsePayload, 1)
	h.probeMu.Lock()
	h.outboundWaiters[reqID] = ch
	h.probeMu.Unlock()
	defer func() {
		h.probeMu.Lock()
		delete(h.outboundWaiters, reqID)
		h.probeMu.Unlock()
	}()

	payload := TestOutboundRequestPayload{
		RequestID:  reqID,
		OutboundID: outboundID,
		Protocol:   protocol,
		Endpoint:   endpoint,
		TimeoutMs:  timeoutMs,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return netprobe.OutboundProbeResult{}, err
	}
	if err := c.send(Envelope{
		Type:    TypeTestOutbound,
		Payload: raw,
	}); err != nil {
		return netprobe.OutboundProbeResult{}, err
	}

	waitTimeout := 8 * time.Second
	if timeoutMs > 0 {
		cand := time.Duration(timeoutMs)*time.Millisecond + 4*time.Second
		if cand > waitTimeout {
			waitTimeout = cand
		}
	}
	timer := time.NewTimer(waitTimeout)
	defer timer.Stop()

	select {
	case resp := <-ch:
		return netprobe.OutboundProbeResult{
			Reachable: resp.Reachable,
			PingMs:    resp.PingMs,
			Error:     resp.Error,
		}, nil
	case <-ctx.Done():
		return netprobe.OutboundProbeResult{}, ctx.Err()
	case <-timer.C:
		return netprobe.OutboundProbeResult{}, errors.New("outbound test timed out")
	}
}

func (h *Hub) ProbeNetworkOnNode(ctx context.Context, nodeID int64, req netprobe.NetworkProbeRequest) (netprobe.NetworkProbeResult, error) {
	h.mu.RLock()
	c, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok || c == nil {
		return netprobe.NetworkProbeResult{}, errors.New("node is not connected")
	}

	reqID := uuid.NewString()
	ch := make(chan ProbeNetworkResponsePayload, 1)
	h.probeMu.Lock()
	h.networkWaiters[reqID] = ch
	h.probeMu.Unlock()
	defer func() {
		h.probeMu.Lock()
		delete(h.networkWaiters, reqID)
		h.probeMu.Unlock()
	}()

	raw, err := json.Marshal(ProbeNetworkRequestPayload{
		RequestID: reqID,
		Request:   req,
	})
	if err != nil {
		return netprobe.NetworkProbeResult{}, err
	}
	if err := c.send(Envelope{
		Type:    TypeProbeNetwork,
		Payload: raw,
	}); err != nil {
		return netprobe.NetworkProbeResult{}, err
	}

	waitTimeout := 10 * time.Second
	if req.TimeoutMs > 0 {
		cand := time.Duration(req.TimeoutMs)*time.Millisecond + 5*time.Second
		if cand > waitTimeout {
			waitTimeout = cand
		}
	}
	timer := time.NewTimer(waitTimeout)
	defer timer.Stop()

	select {
	case resp := <-ch:
		if resp.Error != "" {
			return resp.Result, errors.New(resp.Error)
		}
		return resp.Result, nil
	case <-ctx.Done():
		return netprobe.NetworkProbeResult{}, ctx.Err()
	case <-timer.C:
		return netprobe.NetworkProbeResult{}, errors.New("network probe timed out")
	}
}

func (h *Hub) TestTunnelOnNode(ctx context.Context, nodeID, tunnelID int64, timeoutMs int) (TestTunnelResponsePayload, error) {
	h.mu.RLock()
	c, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok || c == nil {
		return TestTunnelResponsePayload{}, errors.New("iran relay node is not connected")
	}

	reqID := uuid.NewString()
	ch := make(chan TestTunnelResponsePayload, 1)
	h.probeMu.Lock()
	h.tunnelTestWaiters[reqID] = ch
	h.probeMu.Unlock()
	defer func() {
		h.probeMu.Lock()
		delete(h.tunnelTestWaiters, reqID)
		h.probeMu.Unlock()
	}()

	raw, err := json.Marshal(TestTunnelRequestPayload{
		RequestID: reqID,
		TunnelID:  tunnelID,
		TimeoutMs: timeoutMs,
	})
	if err != nil {
		return TestTunnelResponsePayload{}, err
	}
	if err := c.send(Envelope{
		Type:    TypeTestTunnel,
		Payload: raw,
	}); err != nil {
		return TestTunnelResponsePayload{}, err
	}

	waitTimeout := 8 * time.Second
	if timeoutMs > 0 {
		cand := time.Duration(timeoutMs)*time.Millisecond + 3*time.Second
		if cand > waitTimeout {
			waitTimeout = cand
		}
	}
	timer := time.NewTimer(waitTimeout)
	defer timer.Stop()

	select {
	case resp := <-ch:
		return resp, nil
	case <-ctx.Done():
		return TestTunnelResponsePayload{}, ctx.Err()
	case <-timer.C:
		return TestTunnelResponsePayload{}, errors.New("tunnel link test timed out")
	}
}

func (h *Hub) InstallEngineOnNode(ctx context.Context, nodeID int64, engine, targetVersion string) (InstallEngineResponsePayload, error) {
	h.mu.RLock()
	c, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok || c == nil {
		return InstallEngineResponsePayload{}, errors.New("node is not connected")
	}

	reqID := uuid.NewString()
	ch := make(chan InstallEngineResponsePayload, 1)
	h.probeMu.Lock()
	h.engineInstallWaiters[reqID] = ch
	h.probeMu.Unlock()
	defer func() {
		h.probeMu.Lock()
		delete(h.engineInstallWaiters, reqID)
		h.probeMu.Unlock()
	}()

	eng := strings.ToLower(strings.TrimSpace(engine))
	ver := strings.TrimSpace(targetVersion)
	if ver == "" {
		ver = "latest"
	}
	arch := c.arch
	if arch == "" {
		arch = "amd64"
	}
	mappedArch, aErr := selfupdate.MapArch(arch)
	if aErr != nil {
		mappedArch = "amd64"
	}
	raw, err := json.Marshal(InstallEngineRequestPayload{
		RequestID:         reqID,
		Engine:            eng,
		Version:           ver,
		MasterArtifactURL: fmt.Sprintf("/agent/artifacts/%s/%s/%s", eng, ver, mappedArch),
	})
	if err != nil {
		return InstallEngineResponsePayload{}, err
	}
	if err := c.send(Envelope{
		Type:    TypeInstallEngine,
		Seq:     time.Now().UTC().UnixNano(),
		Payload: raw,
	}); err != nil {
		return InstallEngineResponsePayload{}, err
	}

	timer := time.NewTimer(660 * time.Second)
	defer timer.Stop()

	select {
	case resp := <-ch:
		return resp, nil
	case <-ctx.Done():
		return InstallEngineResponsePayload{}, ctx.Err()
	case <-timer.C:
		return InstallEngineResponsePayload{}, errors.New("engine installation timed out")
	}
}

func (h *Hub) PushSyncTunnels(ctx context.Context, nodeID int64) error {
	h.mu.RLock()
	c, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok || c == nil {
		return nil
	}

	payload, err := h.BuildSyncTunnels(ctx, nodeID)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return c.send(Envelope{
		Type:    TypeSyncTunnels,
		Seq:     payload.Version,
		Payload: raw,
	})
}

func (h *Hub) BuildSyncTunnels(ctx context.Context, nodeID int64) (*SyncTunnelsPayload, error) {
	tunnels, err := h.store.ListTunnels(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	items := make([]SyncTunnelItem, 0, len(tunnels))
	for _, t := range tunnels {
		if !t.Enabled {
			continue
		}
		role := "iran"
		peerHost := t.ForeignNodeHost
		if t.ForeignNodeID == nodeID {
			role = "foreign"
			peerHost = t.IranNodeHost
		}
		muxConns := t.Config.MuxConns
		if muxConns <= 0 {
			muxConns = 4
		}
		carryTCP := t.Config.CarryTCP
		carryUDP := t.Config.CarryUDP
		if !carryTCP && !carryUDP {
			switch t.Protocol {
			case "udp":
				carryUDP = true
			case "both":
				carryTCP = true
				carryUDP = true
			default:
				carryTCP = true
			}
		}
		eng := strings.ToLower(strings.TrimSpace(t.Engine))
		if eng == "" {
			eng = "native"
		}
		tlsCertPEM := ""
		tlsKeyPEM := ""
		tlsFingerprint := strings.ToLower(strings.TrimSpace(t.Config.TLSCertFingerprint))
		if strings.TrimSpace(t.Config.TLSCertPath) == "" {
			if t.Config.TLSCertPEM == "" || t.Config.TLSKeyPEM == "" || tlsFingerprint == "" {
				if cPEM, kPEM, fp, gErr := pki.GenerateSelfSignedTunnelCert(t.Config.SNI); gErr == nil {
					t.Config.TLSCertPEM = cPEM
					t.Config.TLSKeyPEM = kPEM
					t.Config.TLSCertFingerprint = fp
					tlsFingerprint = fp
					_, _ = h.store.UpdateTunnel(ctx, &t)
				}
			}
			if role == "iran" {
				tlsCertPEM = t.Config.TLSCertPEM
				tlsKeyPEM = t.Config.TLSKeyPEM
			}
		}
		targetAcceptProxy := t.SendProxyProtocol
		if t.InboundID != nil && *t.InboundID > 0 {
			if linkedInb, iErr := h.store.GetInboundByID(ctx, *t.InboundID); iErr == nil && linkedInb != nil {
				targetAcceptProxy = linkedInb.AcceptProxyProtocol
			}
		}
		ppVer := t.ProxyProtocolVersion
		if ppVer != 1 && ppVer != 2 {
			ppVer = 2
		}
		items = append(items, SyncTunnelItem{
			TunnelID:                  t.ID,
			Name:                      t.Name,
			Role:                      role,
			Engine:                    eng,
			Mode:                      t.Mode,
			Protocol:                  t.Protocol,
			CarryTCP:                  carryTCP,
			CarryUDP:                  carryUDP,
			Preset:                    t.Config.Preset,
			ListenPort:                t.ListenPort,
			TargetHost:                t.Config.TargetHost,
			TargetPort:                t.TargetPort,
			TransportPort:             t.TransportPort,
			PeerHost:                  peerHost,
			MTU:                       t.MTU,
			KeepaliveSec:              t.KeepaliveSec,
			HeartbeatSec:              t.Config.HeartbeatSec,
			PSK:                       t.PSK,
			MuxConns:                  muxConns,
			ConnectionPool:            t.Config.ConnectionPool,
			ChannelSize:               t.Config.ChannelSize,
			NoDelay:                   t.Config.NoDelay,
			ObfsTLS:                   t.Config.ObfsTLS,
			WSPath:                    t.Config.WSPath,
			TrafficLimitBytes:         t.TrafficLimitBytes,
			FallbackMode:              t.Config.FallbackMode,
			NoisePrivateKey:           t.Config.NoisePrivateKey,
			NoisePublicKey:            t.Config.NoisePublicKey,
			TLSCertPath:               t.Config.TLSCertPath,
			TLSKeyPath:                t.Config.TLSKeyPath,
			TLSCertPEM:                tlsCertPEM,
			TLSKeyPEM:                 tlsKeyPEM,
			TLSCertFingerprint:        tlsFingerprint,
			PeerFingerprint:           tlsFingerprint,
			SNI:                       t.Config.SNI,
			AggressivePool:            t.Config.AggressivePool,
			MuxVersion:                t.Config.MuxVersion,
			MuxFrameSize:              t.Config.MuxFrameSize,
			MuxReceiveBuffer:          t.Config.MuxReceiveBuffer,
			MuxStreamBuffer:           t.Config.MuxStreamBuffer,
			MSS:                       t.Config.MSS,
			SoRcvBuf:                  t.Config.SoRcvBuf,
			SoSndBuf:                  t.Config.SoSndBuf,
			DialTimeout:               t.Config.DialTimeout,
			RetryInterval:             t.Config.RetryInterval,
			SendProxyProtocol:         t.SendProxyProtocol,
			ProxyProtocolVersion:      ppVer,
			TargetAcceptProxyProtocol: targetAcceptProxy,
			Enabled:                   t.Enabled,
		})
	}
	return &SyncTunnelsPayload{
		NodeID:        nodeID,
		Version:       time.Now().UTC().UnixNano(),
		MasterVersion: version.Version,
		Tunnels:       items,
	}, nil
}

func (h *Hub) PushSyncState(ctx context.Context, nodeID int64) error {
	h.mu.RLock()
	c, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok || c == nil {
		return nil
	}

	payload, err := h.BuildSyncState(ctx, nodeID)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return c.send(Envelope{
		Type:    TypeSyncState,
		Seq:     payload.Version,
		Payload: raw,
	})
}

func (h *Hub) BuildSyncState(ctx context.Context, nodeID int64) (*SyncStatePayload, error) {
	now := time.Now().UTC()
	_, _ = h.store.MaybeResetDueInbounds(ctx, now)
	inbounds, err := h.store.ListInbounds(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	syncInbounds := make([]SyncInbound, 0, len(inbounds))
	for _, inb := range inbounds {
		if !inb.Enabled {
			continue
		}
		var syncClients []SyncClient
		if inb.QuotaActive(now) {
			clients, err := h.store.ListActiveClientsByInbound(ctx, inb.ID)
			if err != nil {
				return nil, err
			}
			syncClients = make([]SyncClient, 0, len(clients))
			for _, cl := range clients {
				cfgRaw := json.RawMessage(cl.ConfigJSON)
				if len(cfgRaw) == 0 {
					cfgRaw = json.RawMessage("{}")
				}
				syncClients = append(syncClients, SyncClient{
					ClientID:    cl.ID,
					AdminID:     cl.AdminID,
					EmailOrName: cl.EmailOrName,
					Enabled:     cl.Enabled,
					MaxDevices:  cl.MaxDevices,
					Config:      cfgRaw,
				})
			}
		} else {
			syncClients = []SyncClient{}
		}
		settingsRaw := json.RawMessage(inb.SettingsJSON)
		if len(settingsRaw) == 0 {
			settingsRaw = json.RawMessage("{}")
		}
		syncInbounds = append(syncInbounds, SyncInbound{
			InboundID:           inb.ID,
			Tag:                 inb.Tag,
			Protocol:            inb.Protocol,
			Engine:              inb.Engine,
			ListenPort:          inb.ListenPort,
			AcceptProxyProtocol: inb.AcceptProxyProtocol,
			Enabled:             inb.Enabled,
			Settings:            settingsRaw,
			Clients:             syncClients,
		})
	}
	outbounds, err := h.store.ListOutbounds(ctx, nodeID, "")
	if err != nil {
		return nil, err
	}
	syncOutbounds := make([]SyncOutbound, 0, len(outbounds))
	for _, ob := range outbounds {
		if !ob.Enabled {
			continue
		}
		settingsRaw := json.RawMessage(ob.SettingsJSON)
		if len(settingsRaw) == 0 {
			settingsRaw = json.RawMessage("{}")
		}
		syncOutbounds = append(syncOutbounds, SyncOutbound{
			OutboundID: ob.ID,
			Tag:        ob.Tag,
			Protocol:   ob.Protocol,
			Enabled:    ob.Enabled,
			Settings:   settingsRaw,
		})
	}

	rules, err := h.store.ListRoutingRules(ctx, nodeID, 0)
	if err != nil {
		return nil, err
	}
	syncRules := make([]SyncRoutingRule, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		syncRules = append(syncRules, SyncRoutingRule{
			RuleID:          r.ID,
			InboundID:       r.InboundID,
			InboundTag:      r.InboundTag,
			InboundEngine:   r.InboundEngine,
			OutboundID:      r.OutboundID,
			UseWARP:         r.UseWARP,
			WARPOutboundID:  r.WARPOutboundID,
			WARPMode:        r.WARPMode,
			WARPDomains:     r.WARPDomains,
			IPBlacklist:     r.IPBlacklist,
			IPWhitelist:     r.IPWhitelist,
			WhitelistMode:   r.WhitelistMode,
			BlockPrivateIPs: r.BlockPrivateIPs,
			Enabled:         r.Enabled,
		})
	}

	engineAlias := strings.TrimSpace(h.store.GetSettingOrDefault(ctx, "engine_stealth_alias", "mg-engine"))
	if engineAlias == "" {
		engineAlias = "mg-engine"
	}
	antiBan := &AntiBanPolicy{
		BlockPrivate:    !strings.EqualFold(h.store.GetSettingOrDefault(ctx, "antiban_block_private", "true"), "false"),
		BlockBitTorrent: !strings.EqualFold(h.store.GetSettingOrDefault(ctx, "antiban_block_bittorrent", "true"), "false"),
		BlockAbusePorts: !strings.EqualFold(h.store.GetSettingOrDefault(ctx, "antiban_block_abuse_ports", "true"), "false"),
	}

	return &SyncStatePayload{
		NodeID:        nodeID,
		Version:       time.Now().UTC().UnixNano(),
		MasterVersion: h.getMasterVersion(),
		EngineAlias:   engineAlias,
		AntiBan:       antiBan,
		Inbounds:      syncInbounds,
		Outbounds:     syncOutbounds,
		RoutingRules:  syncRules,
	}, nil
}

func (h *Hub) handleAgentWS(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		http.Error(w, "client certificate required", http.StatusUnauthorized)
		return
	}
	clientCert := r.TLS.PeerCertificates[0]
	nodeUUID := clientCert.Subject.CommonName
	fingerprint := pki.CertFingerprint(clientCert)

	node, err := h.store.GetNodeByUUID(r.Context(), nodeUUID)
	if err != nil {
		http.Error(w, "unknown or revoked node", http.StatusForbidden)
		return
	}
	if node.CertFingerprint != fingerprint {
		http.Error(w, "certificate fingerprint mismatch", http.StatusForbidden)
		return
	}
	certRole := pki.ExtractAgentRole(clientCert)
	if node.NodeRole != "" && certRole != "" && certRole != node.NodeRole {
		http.Error(w, "certificate role mismatch", http.StatusForbidden)
		return
	}

	respHeaders := http.Header{}
	respHeaders.Set("X-MixGate-Master-Version", version.Version)
	ws, err := h.upgrader.Upgrade(w, r, respHeaders)
	if err != nil {
		return
	}

	ac := &agentConn{nodeID: node.ID, role: node.NodeRole, arch: "amd64", ws: ws}
	h.mu.Lock()
	if prev, exists := h.conns[node.ID]; exists {
		prev.close()
	}
	h.conns[node.ID] = ac
	h.mu.Unlock()

	wasOffline := node.Status != "online"
	_ = h.store.SetNodeStatus(context.Background(), node.ID, "online")
	if wasOffline && h.events != nil {
		h.events.Publish(events.Event{
			Type:    events.NodeOnline,
			Key:     fmt.Sprintf("node-%d", node.ID),
			Title:   "Node online",
			Message: fmt.Sprintf("Node %s (%s) is online", node.Name, node.Host),
			Data:    map[string]any{"node_id": node.ID, "name": node.Name, "host": node.Host, "role": node.NodeRole},
		})
	}
	if node.NodeRole == "mixel" {
		_ = h.PushSyncTunnels(context.Background(), node.ID)
	} else {
		_ = h.PushSyncState(context.Background(), node.ID)
		if tuns, err := h.store.ListTunnels(context.Background(), node.ID); err == nil && len(tuns) > 0 {
			_ = h.PushSyncTunnels(context.Background(), node.ID)
		}
	}

	defer func() {
		wasActive := false
		h.mu.Lock()
		if cur, ok := h.conns[node.ID]; ok && cur == ac {
			delete(h.conns, node.ID)
			wasActive = true
		}
		h.mu.Unlock()
		ac.close()
		if wasActive {
			_ = h.store.SetNodeStatus(context.Background(), node.ID, "offline")
			if h.events != nil {
				h.events.Publish(events.Event{
					Type:    events.NodeOffline,
					Key:     fmt.Sprintf("node-%d", node.ID),
					Title:   "Node offline",
					Message: fmt.Sprintf("Node %s (%s) disconnected", node.Name, node.Host),
					Data:    map[string]any{"node_id": node.ID, "name": node.Name, "host": node.Host, "role": node.NodeRole},
				})
			}
		}
	}()

	ws.SetReadLimit(4 << 20)
	for {
		_ = ws.SetReadDeadline(time.Now().Add(45 * time.Second))
		var env Envelope
		if err := ws.ReadJSON(&env); err != nil {
			return
		}
		if !IsAllowedMessageType(env.Type) {
			_ = h.store.AppendNodeError(context.Background(), node.ID, "rejected disallowed rpc message type")
			return
		}
		switch env.Type {
		case TypeHeartbeatTelemetry:
			var hb HeartbeatPayload
			if err := json.Unmarshal(env.Payload, &hb); err != nil {
				continue
			}
			h.ProcessHeartbeat(context.Background(), node.ID, hb)
		case TypeSyncAck:
			var ack SyncAckPayload
			if err := json.Unmarshal(env.Payload, &ack); err == nil && !ack.Success && ack.Message != "" {
				_ = h.store.AppendNodeError(context.Background(), node.ID, ack.Message)
			}
		case TypeNodeError:
			var ne NodeErrorPayload
			if err := json.Unmarshal(env.Payload, &ne); err == nil && ne.Message != "" {
				_ = h.store.AppendNodeError(context.Background(), node.ID, fmt.Sprintf("%s: %s", ne.Engine, ne.Message))
			}
		case TypeProbeRealityResult:
			var resp ProbeRealityResponsePayload
			if err := json.Unmarshal(env.Payload, &resp); err == nil && resp.RequestID != "" {
				h.probeMu.Lock()
				waiter, exists := h.probeWaiters[resp.RequestID]
				h.probeMu.Unlock()
				if exists {
					select {
					case waiter <- resp:
					default:
					}
				}
			}
		case TypeTestOutboundResult:
			var resp TestOutboundResponsePayload
			if err := json.Unmarshal(env.Payload, &resp); err == nil && resp.RequestID != "" {
				h.probeMu.Lock()
				waiter, exists := h.outboundWaiters[resp.RequestID]
				h.probeMu.Unlock()
				if exists {
					select {
					case waiter <- resp:
					default:
					}
				}
			}
		case TypeProbeNetworkResult:
			var resp ProbeNetworkResponsePayload
			if err := json.Unmarshal(env.Payload, &resp); err == nil && resp.RequestID != "" {
				h.probeMu.Lock()
				waiter, exists := h.networkWaiters[resp.RequestID]
				h.probeMu.Unlock()
				if exists {
					select {
					case waiter <- resp:
					default:
					}
				}
			}
		case TypeTunnelTelemetry:
			var tel TunnelTelemetryPayload
			if err := json.Unmarshal(env.Payload, &tel); err == nil {
				for _, item := range tel.Tunnels {
					h.applyTunnelTelemetry(context.Background(), item)
				}
			}
		case TypeUpdateStatus:
			var up UpdateStatusPayload
			if err := json.Unmarshal(env.Payload, &up); err == nil && up.Status != "" {
				if up.UpdatedAtUnix == 0 {
					up.UpdatedAtUnix = time.Now().UTC().Unix()
				}
				h.updateMu.Lock()
				tr := h.updateTrackers[node.ID]
				if tr == nil {
					tr = &nodeUpdateTracker{targetVersion: up.TargetVersion}
					h.updateTrackers[node.ID] = tr
				}
				tr.status = up
				h.updateMu.Unlock()
				if up.Status == selfupdate.StatusFailed && up.Message != "" {
					_ = h.store.AppendNodeError(context.Background(), node.ID, "self-update failed: "+up.Message)
				}
			}
		case TypeTestTunnelResult:
			var resp TestTunnelResponsePayload
			if err := json.Unmarshal(env.Payload, &resp); err == nil && resp.RequestID != "" {
				h.probeMu.Lock()
				waiter, exists := h.tunnelTestWaiters[resp.RequestID]
				h.probeMu.Unlock()
				if exists {
					select {
					case waiter <- resp:
					default:
					}
				}
			}
		case TypeInstallEngineResult:
			var resp InstallEngineResponsePayload
			if err := json.Unmarshal(env.Payload, &resp); err == nil && resp.RequestID != "" {
				h.probeMu.Lock()
				waiter, exists := h.engineInstallWaiters[resp.RequestID]
				h.probeMu.Unlock()
				if exists {
					select {
					case waiter <- resp:
					default:
					}
				}
			}
		}
	}
}

func (h *Hub) applyTunnelTelemetry(ctx context.Context, item TunnelTelemetryItem) {
	role := strings.ToLower(strings.TrimSpace(item.Role))
	if role == "" {
		role = "iran"
	}
	prev, prevErr := h.store.GetTunnelByID(ctx, item.TunnelID)
	_ = h.store.UpdateTunnelRoleTelemetry(ctx, item.TunnelID, role, item.Status, item.LatencyMs, item.PacketLoss, item.RxBytes, item.TxBytes, item.ActiveConns, item.LastError)
	if role != "iran" || prevErr != nil || h.events == nil || prev.Status == item.Status {
		return
	}
	switch {
	case item.Status == "down" && prev.Status != "down":
		h.events.Publish(events.Event{
			Type:    events.TunnelDown,
			Key:     fmt.Sprintf("tunnel-%d", prev.ID),
			Title:   "Tunnel down",
			Message: fmt.Sprintf("Tunnel %s is down (%s)", prev.Name, item.LastError),
			Data:    map[string]any{"tunnel_id": prev.ID, "name": prev.Name, "status": item.Status, "error": item.LastError},
		})
	case item.Status == "up" && prev.Status == "down":
		h.events.Publish(events.Event{
			Type:    events.TunnelUp,
			Key:     fmt.Sprintf("tunnel-%d", prev.ID),
			Title:   "Tunnel recovered",
			Message: fmt.Sprintf("Tunnel %s is up (RTT %.1f ms)", prev.Name, item.LatencyMs),
			Data:    map[string]any{"tunnel_id": prev.ID, "name": prev.Name, "status": item.Status, "latency_ms": item.LatencyMs},
		})
	}
}

func (h *Hub) recordClusterMetrics(nodeID int64, rxRate, txRate int64, tcpConns, udpConns, onlineClients int) {
	now := time.Now().UTC()
	h.metricsMu.Lock()
	defer h.metricsMu.Unlock()

	h.nodeMetrics[nodeID] = nodeLiveMetric{
		RxRate:         rxRate,
		TxRate:         txRate,
		TCPConnections: tcpConns,
		UDPConnections: udpConns,
		OnlineClients:  onlineClients,
		UpdatedAt:      now,
	}

	var totalRx, totalTx int64
	var totalTCP, totalUDP int
	for id, m := range h.nodeMetrics {
		if now.Sub(m.UpdatedAt) > 2*time.Minute {
			delete(h.nodeMetrics, id)
			continue
		}
		totalRx += m.RxRate
		totalTx += m.TxRate
		totalTCP += m.TCPConnections
		totalUDP += m.UDPConnections
	}

	totalOnline := h.TotalOnlineClients()
	if totalOnline == 0 {
		for _, m := range h.nodeMetrics {
			totalOnline += m.OnlineClients
		}
	}

	pt := models.TrafficPoint{
		Timestamp:      now.Format(time.RFC3339),
		RxBytes:        totalRx,
		TxBytes:        totalTx,
		OnlineClients:  totalOnline,
		TCPConnections: totalTCP,
		UDPConnections: totalUDP,
	}
	h.metricsRing = append(h.metricsRing, pt)
	if len(h.metricsRing) > 60 {
		h.metricsRing = h.metricsRing[len(h.metricsRing)-60:]
	}
}

func (h *Hub) ClusterConnections() (tcp int, udp int) {
	now := time.Now().UTC()
	h.metricsMu.RLock()
	defer h.metricsMu.RUnlock()
	for _, m := range h.nodeMetrics {
		if now.Sub(m.UpdatedAt) <= 2*time.Minute {
			tcp += m.TCPConnections
			udp += m.UDPConnections
		}
	}
	return tcp, udp
}

func (h *Hub) MetricsTimeline(limit int) []models.TrafficPoint {
	h.metricsMu.RLock()
	defer h.metricsMu.RUnlock()
	n := len(h.metricsRing)
	if n == 0 {
		return []models.TrafficPoint{}
	}
	start := 0
	if limit > 0 && n > limit {
		start = n - limit
	}
	out := make([]models.TrafficPoint, n-start)
	copy(out, h.metricsRing[start:])
	return out
}

type clientNodeOnlineEntry struct {
	NodeID      int64
	NodeName    string
	IPs         []string
	DeviceCount int
	UpdatedAt   time.Time
}

func (h *Hub) RecordClientOnline(nodeID int64, nodeName string, clientID int64, online bool, ips []string, deviceCount int) ([]string, int, []models.ClientOnlineIP) {
	now := time.Now().UTC()
	cleanIPs := make([]string, 0, len(ips))
	seenLocal := make(map[string]struct{}, len(ips))
	for _, raw := range ips {
		ip := strings.TrimSpace(raw)
		if ip == "" {
			continue
		}
		if _, ok := seenLocal[ip]; !ok {
			seenLocal[ip] = struct{}{}
			cleanIPs = append(cleanIPs, ip)
		}
	}
	sort.Strings(cleanIPs)
	cnt := deviceCount
	if len(cleanIPs) > cnt {
		cnt = len(cleanIPs)
	}
	if !online {
		cleanIPs = nil
		cnt = 0
	} else if cnt == 0 {
		cnt = 1
	}

	h.clientOnlineMu.Lock()
	byNode, ok := h.clientOnlineByNode[clientID]
	if !ok {
		byNode = make(map[int64]clientNodeOnlineEntry)
		h.clientOnlineByNode[clientID] = byNode
	}
	if !online && cnt == 0 {
		delete(byNode, nodeID)
	} else {
		byNode[nodeID] = clientNodeOnlineEntry{
			NodeID:      nodeID,
			NodeName:    nodeName,
			IPs:         cleanIPs,
			DeviceCount: cnt,
			UpdatedAt:   now,
		}
	}
	mergedIPs, totalCount, ipNodes := aggregateClientOnlineLocked(byNode, now)
	if len(byNode) == 0 {
		delete(h.clientOnlineByNode, clientID)
	}
	h.clientOnlineMu.Unlock()
	return mergedIPs, totalCount, ipNodes
}

func (h *Hub) GetClientOnlineSnapshot(clientID int64) ([]string, int, []models.ClientOnlineIP) {
	now := time.Now().UTC()
	h.clientOnlineMu.Lock()
	defer h.clientOnlineMu.Unlock()
	byNode, ok := h.clientOnlineByNode[clientID]
	if !ok || len(byNode) == 0 {
		return nil, 0, nil
	}
	ips, total, ipNodes := aggregateClientOnlineLocked(byNode, now)
	if len(byNode) == 0 {
		delete(h.clientOnlineByNode, clientID)
	}
	return ips, total, ipNodes
}

func aggregateClientOnlineLocked(byNode map[int64]clientNodeOnlineEntry, now time.Time) ([]string, int, []models.ClientOnlineIP) {
	seenIP := make(map[string]struct{})
	mergedIPs := make([]string, 0)
	ipNodes := make([]models.ClientOnlineIP, 0)
	fallbackCount := 0
	for nid, entry := range byNode {
		if now.Sub(entry.UpdatedAt) > 90*time.Second {
			delete(byNode, nid)
			continue
		}
		if len(entry.IPs) == 0 && entry.DeviceCount > 0 {
			fallbackCount += entry.DeviceCount
		}
		for _, ip := range entry.IPs {
			ipNodes = append(ipNodes, models.ClientOnlineIP{
				IP:       ip,
				NodeID:   entry.NodeID,
				NodeName: entry.NodeName,
			})
			if _, exists := seenIP[ip]; !exists {
				seenIP[ip] = struct{}{}
				mergedIPs = append(mergedIPs, ip)
			}
		}
	}
	sort.Strings(mergedIPs)
	sort.Slice(ipNodes, func(i, j int) bool {
		if ipNodes[i].IP != ipNodes[j].IP {
			return ipNodes[i].IP < ipNodes[j].IP
		}
		return ipNodes[i].NodeID < ipNodes[j].NodeID
	})
	totalCount := len(mergedIPs) + fallbackCount
	return mergedIPs, totalCount, ipNodes
}

func (h *Hub) OnlineCountByNode() map[int64]int {
	now := time.Now().UTC()
	h.clientOnlineMu.Lock()
	defer h.clientOnlineMu.Unlock()
	counts := make(map[int64]int)
	for cid, byNode := range h.clientOnlineByNode {
		for nid, entry := range byNode {
			if now.Sub(entry.UpdatedAt) > 90*time.Second {
				delete(byNode, nid)
				continue
			}
			if len(entry.IPs) > 0 || entry.DeviceCount > 0 {
				counts[nid]++
			}
		}
		if len(byNode) == 0 {
			delete(h.clientOnlineByNode, cid)
		}
	}
	return counts
}

func (h *Hub) OnlineCountForNode(nodeID int64) int {
	return h.OnlineCountByNode()[nodeID]
}

func (h *Hub) TotalOnlineClients() int {
	now := time.Now().UTC()
	h.clientOnlineMu.Lock()
	defer h.clientOnlineMu.Unlock()
	total := 0
	for cid, byNode := range h.clientOnlineByNode {
		online := false
		for nid, entry := range byNode {
			if now.Sub(entry.UpdatedAt) > 90*time.Second {
				delete(byNode, nid)
				continue
			}
			if len(entry.IPs) > 0 || entry.DeviceCount > 0 {
				online = true
			}
		}
		if len(byNode) == 0 {
			delete(h.clientOnlineByNode, cid)
			continue
		}
		if online {
			total++
		}
	}
	return total
}

func (h *Hub) EnrichNodesWithOnlineState(nodes []models.Node) {
	counts := h.OnlineCountByNode()
	for i := range nodes {
		if c, ok := counts[nodes[i].ID]; ok {
			nodes[i].ActiveClients = c
		}
	}
}

func (h *Hub) ProcessHeartbeat(ctx context.Context, nodeID int64, hb HeartbeatPayload) {
	if strings.TrimSpace(hb.AgentArch) != "" {
		h.mu.Lock()
		if c, ok := h.conns[nodeID]; ok && c != nil {
			c.arch = strings.TrimSpace(hb.AgentArch)
		}
		h.mu.Unlock()
	}
	if hb.UpdateStatus != nil && hb.UpdateStatus.Status != "" {
		h.updateMu.Lock()
		tr := h.updateTrackers[nodeID]
		if tr == nil {
			tr = &nodeUpdateTracker{targetVersion: hb.UpdateStatus.TargetVersion}
			h.updateTrackers[nodeID] = tr
		}
		tr.status = *hb.UpdateStatus
		h.updateMu.Unlock()
	}
	if strings.TrimSpace(hb.AgentVersion) != "" && strings.TrimSpace(hb.AgentVersion) == h.getMasterVersion() {
		h.updateMu.Lock()
		delete(h.updateTrackers, nodeID)
		h.updateMu.Unlock()
	}

	nodeName := ""
	if n, nErr := h.store.GetNodeByID(ctx, nodeID); nErr == nil && n != nil {
		nodeName = n.Name
	}

	nodesToResync := make(map[int64]bool)
	for _, stat := range hb.PeerStats {
		var hs *time.Time
		if stat.LastHandshakeUnix > 0 {
			t := time.Unix(stat.LastHandshakeUnix, 0).UTC()
			hs = &t
		}
		mergedIPs, deviceCount, _ := h.RecordClientOnline(nodeID, nodeName, stat.ClientID, stat.Online, stat.OnlineIPs, stat.OnlineDeviceCount)
		effectiveOnline := stat.Online || deviceCount > 0

		var autoDisabled bool
		var reason, clientName string
		var err error
		if stat.IsDelta {
			_, autoDisabled, reason, clientName, err = h.store.ApplyClientInboundDeltaTelemetry(
				ctx, stat.ClientID, stat.InboundID, stat.RxBytes, stat.TxBytes, effectiveOnline, mergedIPs, hs,
			)
		} else {
			_, autoDisabled, reason, clientName, err = h.store.ApplyClientInboundTelemetryDetailed(
				ctx, stat.ClientID, stat.InboundID, stat.RxBytes, stat.TxBytes, effectiveOnline, hs,
			)
		}
		if err != nil && !errors.Is(err, database.ErrNotFound) {
			log.Printf("telemetry apply error for client %d: %v", stat.ClientID, err)
			continue
		}
		if cl, cErr := h.store.GetClientByID(ctx, stat.ClientID); cErr == nil && cl != nil {
			if cl.MaxDevices > 0 && deviceCount > cl.MaxDevices {
				if !cl.Throttled {
					_ = h.store.SetClientThrottled(ctx, cl.ID, true)
					_ = h.store.InsertAuditLog(ctx, nil, "client.device_limit_exceeded", "client", fmt.Sprintf("%d", cl.ID), "", map[string]any{
						"node_id":             nodeID,
						"online_device_count": deviceCount,
						"max_devices":         cl.MaxDevices,
						"online_ips":          mergedIPs,
					})
				}
			} else if cl.Throttled && (cl.MaxDevices <= 0 || deviceCount <= cl.MaxDevices) {
				_ = h.store.SetClientThrottled(ctx, cl.ID, false)
			}
		}
		if stat.InboundID > 0 && (stat.RxBytes > 0 || stat.TxBytes > 0) {
			if inb, iErr := h.store.GetInboundByID(ctx, stat.InboundID); iErr == nil && inb != nil && !inb.QuotaActive(time.Now().UTC()) {
				nodesToResync[nodeID] = true
			}
		}
		if autoDisabled {
			nodesToResync[nodeID] = true
			if nIDs, nErr := h.store.ListNodeIDsForClient(ctx, stat.ClientID); nErr == nil {
				for _, nid := range nIDs {
					nodesToResync[nid] = true
				}
			}
			if h.events != nil {
				switch reason {
				case "quota_reached":
					h.events.Publish(events.Event{
						Type:    events.ClientQuotaReached,
						Key:     fmt.Sprintf("client-%d", stat.ClientID),
						Title:   "Client quota reached",
						Message: fmt.Sprintf("Client %s exhausted traffic quota", clientName),
						Data:    map[string]any{"client_id": stat.ClientID, "name": clientName, "node_id": nodeID},
					})
				case "expired":
					h.events.Publish(events.Event{
						Type:    events.ClientExpired,
						Key:     fmt.Sprintf("client-%d", stat.ClientID),
						Title:   "Client expired",
						Message: fmt.Sprintf("Client %s expired", clientName),
						Data:    map[string]any{"client_id": stat.ClientID, "name": clientName, "node_id": nodeID},
					})
				}
			}
		}
	}

	effectiveNodeOnline := h.OnlineCountForNode(nodeID)
	if len(hb.PeerStats) == 0 && hb.ActiveConnections > effectiveNodeOnline {
		effectiveNodeOnline = hb.ActiveConnections
	}

	h.recordClusterMetrics(nodeID, hb.NetRxRate, hb.NetTxRate, hb.TCPConnections, hb.UDPConnections, effectiveNodeOnline)

	_ = h.store.UpdateNodeTelemetryFull(
		ctx,
		nodeID,
		hb.AgentVersion,
		hb.CPUUsage,
		hb.RAMUsage,
		hb.DiskUsage,
		hb.NetRxRate,
		hb.NetTxRate,
		effectiveNodeOnline,
		hb.EngineStatus,
		hb.Errors,
	)

	for _, flap := range hb.FlappingEvents {
		_ = h.store.RecordClientFlapping(ctx, flap.ClientID, true)
		_ = h.store.InsertAuditLog(ctx, nil, "client.ip_flapping", "client", fmt.Sprintf("%d", flap.ClientID), "", map[string]any{
			"node_id":        nodeID,
			"inbound_id":     flap.InboundID,
			"distinct_ips":   flap.DistinctIPs,
			"window_seconds": flap.WindowSeconds,
		})
	}

	for _, item := range hb.TunnelStats {
		h.applyTunnelTelemetry(ctx, item)
	}

	for nid := range nodesToResync {
		_ = h.PushSyncState(ctx, nid)
	}
	if strings.TrimSpace(hb.AgentVersion) != "" && strings.TrimSpace(hb.AgentVersion) != h.getMasterVersion() {
		go h.maybeAutoUpdateNode(nodeID, hb.AgentVersion)
	}
}

func (h *Hub) monitorStaleNodes() {
	defer close(h.monitorStopped)
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-h.monitorStopCh:
			return
		case <-ticker.C:
			ctx := context.Background()
			stale, _ := h.store.ListStaleOnlineNodes(ctx, h.staleTimeout)
			_, _ = h.store.MarkStaleNodesOffline(ctx, h.staleTimeout)
			if h.events != nil {
				for _, n := range stale {
					h.events.Publish(events.Event{
						Type:    events.NodeOffline,
						Key:     fmt.Sprintf("node-%d", n.ID),
						Title:   "Node offline",
						Message: fmt.Sprintf("Node %s (%s) heartbeat timed out", n.Name, n.Host),
						Data:    map[string]any{"node_id": n.ID, "name": n.Name, "host": n.Host, "role": n.NodeRole},
					})
				}
			}
		}
	}
}
