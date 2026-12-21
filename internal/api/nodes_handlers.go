package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/middleware"
	"mixgate/internal/models"
	"mixgate/internal/pki"
	"mixgate/internal/version"
)

type createEnrollTokenRequest struct {
	NodeName   string `json:"node_name"`
	TargetType string `json:"target_type"`
}

type enrollAgentRequest struct {
	Token        string `json:"token"`
	CSRPEM       string `json:"csr_pem"`
	Host         string `json:"host"`
	AgentVersion string `json:"agent_version"`
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	nodes, err := s.store.ListNodes(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load nodes")
		return
	}

	if admin.Role != models.RoleSuperAdmin {
		nodes = filterNodesForReseller(admin, nodes)
	}
	if s.hub != nil {
		s.hub.EnrichNodesWithUpdateState(nodes)
		s.hub.EnrichNodesWithOnlineState(nodes)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes":          nodes,
		"master_version": version.Version,
	})
}

func (s *Server) handleUpdateNode(w http.ResponseWriter, r *http.Request) {
	if s.hub == nil {
		writeError(w, http.StatusServiceUnavailable, "control plane hub unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	var req struct {
		Force bool `json:"force"`
	}
	_ = decodeJSON(r, &req)
	if err := s.hub.TriggerNodeUpdate(r.Context(), id, true); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "dispatched",
		"node_id":        id,
		"target_version": version.Version,
	})
}

func (s *Server) handleUpdateAllNodes(w http.ResponseWriter, r *http.Request) {
	if s.hub == nil {
		writeError(w, http.StatusServiceUnavailable, "control plane hub unavailable")
		return
	}
	triggered, skipped, errs := s.hub.TriggerUpdateAll(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"target_version": version.Version,
		"triggered":      triggered,
		"skipped":        skipped,
		"errors":         errs,
	})
}

func (s *Server) handleRestartNodeEngine(w http.ResponseWriter, r *http.Request) {
	if s.hub == nil {
		writeError(w, http.StatusServiceUnavailable, "control plane hub unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	var req struct {
		Engine string `json:"engine"`
	}
	_ = decodeJSON(r, &req)
	if err := s.hub.RestartNodeEngine(r.Context(), id, req.Engine); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "restarting",
		"node_id": id,
	})
}

func (s *Server) handleInstallNodeEngine(w http.ResponseWriter, r *http.Request) {
	if s.hub == nil {
		writeError(w, http.StatusServiceUnavailable, "control plane hub unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	var req struct {
		Engine  string `json:"engine"`
		Version string `json:"version"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid engine install payload")
		return
	}
	eng := strings.ToLower(strings.TrimSpace(req.Engine))
	if eng != "backhaul" && eng != "rathole" && eng != "gost" {
		writeError(w, http.StatusBadRequest, "engine must be backhaul, rathole, or gost")
		return
	}
	resp, err := s.hub.InstallEngineOnNode(r.Context(), id, eng, strings.TrimSpace(req.Version))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if resp.Error != "" {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"engine":    resp.Engine,
			"installed": resp.Installed,
			"version":   resp.Version,
			"path":      resp.Path,
			"error":     resp.Error,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"engine":    resp.Engine,
		"installed": resp.Installed,
		"version":   resp.Version,
		"path":      resp.Path,
	})
}

func (s *Server) handleCreateEnrollToken(w http.ResponseWriter, r *http.Request) {
	var req createEnrollTokenRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	nodeName := strings.TrimSpace(req.NodeName)
	if nodeName == "" || len(nodeName) > 64 {
		writeError(w, http.StatusBadRequest, "node_name is required (max 64 chars)")
		return
	}
	targetType := strings.TrimSpace(req.TargetType)
	if targetType == "" {
		targetType = "node_mix"
	}
	if targetType != "node_mix" && targetType != "mixel" {
		writeError(w, http.StatusBadRequest, "invalid target_type")
		return
	}

	rawToken, err := crypto.RandomTokenHex(24)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate enrollment token")
		return
	}
	expiresAt := time.Now().UTC().Add(10 * time.Minute)
	tokenHash := pki.HashToken(rawToken)
	if _, err := s.store.CreateEnrollmentToken(r.Context(), tokenHash, targetType, nodeName, expiresAt); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to store enrollment token")
		return
	}

	masterURL := s.resolveMasterEnrollURL(r)
	var cmd string
	if targetType == models.NodeRoleMixel {
		cmd = fmt.Sprintf("bash <(curl -fsSL %s/api/bootstrap/mixel/%s)", masterURL, rawToken)
	} else {
		cmd = fmt.Sprintf("bash <(curl -fsSL %s/api/bootstrap/node/%s)", masterURL, rawToken)
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"token":       rawToken,
		"node_name":   nodeName,
		"target_type": targetType,
		"expires_at":  expiresAt.Format(time.RFC3339),
		"command":     cmd,
	})
}

func (s *Server) handleEnrollAgent(w http.ResponseWriter, r *http.Request) {
	if s.ca == nil {
		writeError(w, http.StatusServiceUnavailable, "master CA not initialized")
		return
	}

	var req enrollAgentRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid enrollment payload")
		return
	}
	if strings.TrimSpace(req.Token) == "" || strings.TrimSpace(req.CSRPEM) == "" {
		writeError(w, http.StatusBadRequest, "token and csr_pem are required")
		return
	}

	tok, err := s.store.ConsumeEnrollmentToken(r.Context(), pki.HashToken(strings.TrimSpace(req.Token)))
	if err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	nodeUUID := uuid.NewString()
	role := tok.TargetType
	if role != models.NodeRoleMixel {
		role = models.NodeRoleMix
	}
	clientCertPEM, fingerprint, err := s.ca.SignAgentCSRWithRole([]byte(req.CSRPEM), nodeUUID, role, 365*24*time.Hour)
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to sign CSR: "+err.Error())
		return
	}

	host := strings.TrimSpace(req.Host)
	if host == "" {
		host = r.RemoteAddr
	}
	node := &models.Node{
		NodeUUID:        nodeUUID,
		Name:            tok.NodeName,
		Host:            host,
		NodeRole:        role,
		AgentVersion:    strings.TrimSpace(req.AgentVersion),
		CertFingerprint: fingerprint,
		Status:          "offline",
		ErrorLogs:       []string{},
	}
	nodeID, err := s.store.CreateNode(r.Context(), node)
	if err != nil {
		writeError(w, http.StatusConflict, "failed to register node (duplicate name?): "+err.Error())
		return
	}

	_ = s.store.InsertAuditLog(r.Context(), nil, "node.enroll", "node", fmt.Sprintf("%d", nodeID), r.RemoteAddr, map[string]any{
		"node_name":   tok.NodeName,
		"node_uuid":   nodeUUID,
		"target_type": tok.TargetType,
	})

	writeJSON(w, http.StatusCreated, map[string]any{
		"node_id":         nodeID,
		"node_uuid":       nodeUUID,
		"client_cert_pem": string(clientCertPEM),
		"ca_cert_pem":     string(s.ca.CertPEM),
		"control_port":    s.cfg.ControlPort,
		"master_version":  version.Version,
	})
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}

	if s.hub != nil {
		s.hub.DisconnectNode(id)
	}
	if err := s.store.DeleteNode(r.Context(), id); err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete node")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "revoked_and_deleted"})
}

func (s *Server) handleDashboardInfo(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var scopeAdminID int64
	if admin.Role != models.RoleSuperAdmin {
		scopeAdminID = admin.ID
	}

	totalUsers, onlineUsers, deletedClients, totalTraffic, err := s.store.GetDashboardTotals(r.Context(), scopeAdminID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to compute dashboard totals")
		return
	}

	nodes, err := s.store.ListNodes(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load nodes")
		return
	}
	if admin.Role != models.RoleSuperAdmin {
		nodes = filterNodesForReseller(admin, nodes)
	}
	if s.hub != nil {
		s.hub.EnrichNodesWithUpdateState(nodes)
		s.hub.EnrichNodesWithOnlineState(nodes)
		if admin.Role == models.RoleSuperAdmin {
			if hubOnline := int64(s.hub.TotalOnlineClients()); hubOnline > 0 {
				onlineUsers = hubOnline
			}
		}
	}

	onlineNodes := 0
	for _, n := range nodes {
		if n.Status == "online" {
			onlineNodes++
		}
	}

	timeline, err := s.store.ListTrafficTimeline(r.Context(), 30)
	if err != nil {
		timeline = []models.TrafficPoint{}
	}

	tunnels, err := s.store.ListTunnels(r.Context(), 0)
	if err != nil {
		tunnels = []models.Tunnel{}
	}
	for i := range tunnels {
		normalizeLoadedTunnelConfig(&tunnels[i])
	}

	nodePanels, err := s.store.ListNodePanels(r.Context())
	if err != nil {
		nodePanels = []models.NodePanel{}
	}
	for _, np := range nodePanels {
		if np.Enabled && np.Status == models.PanelStatusOnline {
			onlineUsers += int64(np.OnlineClients)
		}
	}

	uptimeSec := int64(0)
	if !s.startedAt.IsZero() {
		uptimeSec = int64(time.Since(s.startedAt).Seconds())
		if uptimeSec < 1 {
			uptimeSec = 1
		}
	}
	autoUpdate := !strings.EqualFold(s.store.GetSettingOrDefault(r.Context(), "auto_update_agents", "true"), "false")

	tcpConns, udpConns := 0, 0
	liveMetrics := []models.TrafficPoint{}
	if s.hub != nil {
		tcpConns, udpConns = s.hub.ClusterConnections()
		liveMetrics = s.hub.MetricsTimeline(30)
	}
	if len(liveMetrics) == 0 && len(timeline) > 0 {
		liveMetrics = timeline
	}

	writeJSON(w, http.StatusOK, models.DashboardInfo{
		MasterVersion:    version.Version,
		DBEngine:         s.store.Engine(),
		XrayVersion:      s.detectActiveXrayVersion(r.Context()),
		PanelUptimeSec:   uptimeSec,
		AutoUpdateAgents: autoUpdate,
		TotalUsers:       totalUsers,
		OnlineUsers:      onlineUsers,
		DeletedClients:   deletedClients,
		TotalTraffic:     totalTraffic,
		OnlineNodes:      onlineNodes,
		TotalNodes:       len(nodes),
		TCPConnections:   tcpConns,
		UDPConnections:   udpConns,
		Nodes:            nodes,
		NodePanels:       nodePanels,
		Tunnels:          tunnels,
		TrafficTimeline:  timeline,
		LiveMetrics:      liveMetrics,
	})
}

func (s *Server) resolveMasterEnrollURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	panelDomain := s.store.GetSettingOrDefault(r.Context(), "panel_domain", s.cfg.PanelDomain)
	if panelDomain != "" {
		return fmt.Sprintf("%s://%s:%d", scheme, panelDomain, s.cfg.PanelPort)
	}
	if r.Host != "" {
		return fmt.Sprintf("%s://%s", scheme, r.Host)
	}
	host := s.cfg.PublicIP
	if host == "" {
		host = "127.0.0.1"
	}
	return fmt.Sprintf("%s://%s:%d", scheme, host, s.cfg.PanelPort)
}

func filterNodesForReseller(admin *models.Admin, nodes []models.Node) []models.Node {
	if len(admin.Permissions.AllowedNodes) == 0 {
		return nodes
	}
	allowed := make(map[int64]bool, len(admin.Permissions.AllowedNodes))
	for _, id := range admin.Permissions.AllowedNodes {
		allowed[id] = true
	}
	out := make([]models.Node, 0, len(nodes))
	for _, n := range nodes {
		if allowed[n.ID] {
			out = append(out, n)
		}
	}
	return out
}
