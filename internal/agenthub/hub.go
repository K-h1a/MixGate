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
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"mixgate/internal/database"
	"mixgate/internal/events"
	"mixgate/internal/netprobe"
	"mixgate/internal/pki"
	"mixgate/internal/version"
)

type agentConn struct {
	nodeID int64
	ws     *websocket.Conn
	mu     sync.Mutex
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

type Hub struct {
	store    *database.Store
	ca       *pki.CA
	events   *events.Bus
	upgrader websocket.Upgrader

	mu    sync.RWMutex
	conns map[int64]*agentConn

	probeMu           sync.Mutex
	probeWaiters      map[string]chan ProbeRealityResponsePayload
	outboundWaiters   map[string]chan TestOutboundResponsePayload
	networkWaiters    map[string]chan ProbeNetworkResponsePayload
	tunnelTestWaiters map[string]chan TestTunnelResponsePayload

	srv            *http.Server
	staleTimeout   time.Duration
	monitorStopCh  chan struct{}
	monitorStopped chan struct{}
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
		conns:             make(map[int64]*agentConn),
		probeWaiters:      make(map[string]chan ProbeRealityResponsePayload),
		outboundWaiters:   make(map[string]chan TestOutboundResponsePayload),
		networkWaiters:    make(map[string]chan ProbeNetworkResponsePayload),
		tunnelTestWaiters: make(map[string]chan TestTunnelResponsePayload),
		staleTimeout:   30 * time.Second,
		monitorStopCh:  make(chan struct{}),
		monitorStopped: make(chan struct{}),
	}
}

func (h *Hub) SetEventBus(bus *events.Bus) {
	h.events = bus
}

func (h *Hub) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/agent/ws", h.handleAgentWS)
	mux.HandleFunc("/agent/version", h.handleAgentVersion)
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
		items = append(items, SyncTunnelItem{
			TunnelID:       t.ID,
			Name:           t.Name,
			Role:           role,
			Mode:           t.Mode,
			Protocol:       t.Protocol,
			CarryTCP:       carryTCP,
			CarryUDP:       carryUDP,
			Preset:         t.Config.Preset,
			ListenPort:     t.ListenPort,
			TargetHost:     t.Config.TargetHost,
			TargetPort:     t.TargetPort,
			TransportPort:  t.TransportPort,
			PeerHost:       peerHost,
			MTU:            t.MTU,
			KeepaliveSec:   t.KeepaliveSec,
			HeartbeatSec:   t.Config.HeartbeatSec,
			PSK:            t.PSK,
			MuxConns:       muxConns,
			ConnectionPool: t.Config.ConnectionPool,
			ChannelSize:    t.Config.ChannelSize,
			NoDelay:        t.Config.NoDelay,
			ObfsTLS:        t.Config.ObfsTLS,
			WSPath:         t.Config.WSPath,
			Enabled:        t.Enabled,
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
	inbounds, err := h.store.ListInbounds(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	syncInbounds := make([]SyncInbound, 0, len(inbounds))
	for _, inb := range inbounds {
		if !inb.Enabled {
			continue
		}
		clients, err := h.store.ListActiveClientsByInbound(ctx, inb.ID)
		if err != nil {
			return nil, err
		}
		syncClients := make([]SyncClient, 0, len(clients))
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
		settingsRaw := json.RawMessage(inb.SettingsJSON)
		if len(settingsRaw) == 0 {
			settingsRaw = json.RawMessage("{}")
		}
		syncInbounds = append(syncInbounds, SyncInbound{
			InboundID:  inb.ID,
			Tag:        inb.Tag,
			Protocol:   inb.Protocol,
			Engine:     inb.Engine,
			ListenPort: inb.ListenPort,
			Enabled:    inb.Enabled,
			Settings:   settingsRaw,
			Clients:    syncClients,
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

	return &SyncStatePayload{
		NodeID:        nodeID,
		Version:       time.Now().UTC().UnixNano(),
		MasterVersion: version.Version,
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

	ac := &agentConn{nodeID: node.ID, ws: ws}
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
		}
	}
}

func (h *Hub) applyTunnelTelemetry(ctx context.Context, item TunnelTelemetryItem) {
	prev, prevErr := h.store.GetTunnelByID(ctx, item.TunnelID)
	_ = h.store.UpdateTunnelTelemetry(ctx, item.TunnelID, item.Status, item.LatencyMs, item.PacketLoss, item.RxBytes, item.TxBytes, item.LastError)
	if prevErr != nil || h.events == nil || prev.Status == item.Status {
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

func (h *Hub) ProcessHeartbeat(ctx context.Context, nodeID int64, hb HeartbeatPayload) {
	_ = h.store.UpdateNodeTelemetryFull(
		ctx,
		nodeID,
		hb.AgentVersion,
		hb.CPUUsage,
		hb.RAMUsage,
		hb.DiskUsage,
		hb.NetRxRate,
		hb.NetTxRate,
		hb.ActiveConnections,
		hb.EngineStatus,
		hb.Errors,
	)

	needResync := false
	for _, stat := range hb.PeerStats {
		var hs *time.Time
		if stat.LastHandshakeUnix > 0 {
			t := time.Unix(stat.LastHandshakeUnix, 0).UTC()
			hs = &t
		}
		_, autoDisabled, reason, clientName, err := h.store.ApplyClientTelemetryDetailed(ctx, stat.ClientID, stat.RxBytes, stat.TxBytes, stat.Online, hs)
		if err != nil && !errors.Is(err, database.ErrNotFound) {
			log.Printf("telemetry apply error for client %d: %v", stat.ClientID, err)
			continue
		}
		if autoDisabled {
			needResync = true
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

	if needResync {
		_ = h.PushSyncState(ctx, nodeID)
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
