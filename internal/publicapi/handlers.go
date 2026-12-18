package publicapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"mixgate/internal/config"
	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/events"
	"mixgate/internal/models"
	"mixgate/internal/subserver"
)

type ExportResult struct {
	Protocol   string
	Configs    []models.ExportedConfigItem
	PrimaryURI string
	QRPayload  string
}

type Deps struct {
	Store                *database.Store
	Config               *config.Config
	Events               *events.Bus
	GenerateClientConfig func(inb *models.Inbound, name string, maxDevices int, existing []models.Client) (string, error)
	Export               func(ctx context.Context, client *models.Client) (*ExportResult, error)
	PushSync             func(ctx context.Context, nodeID int64)
	BindRemote           func(ctx context.Context, admin *models.Admin, localClientID int64, panelID int64, remoteInboundID string, email string, trafficLimit int64, expiry *time.Time, maxDevices int) error
}

type Handler struct {
	deps    Deps
	limiter *rateLimiter
}

func New(deps Deps) *Handler {
	return &Handler{deps: deps, limiter: newRateLimiter()}
}

func itoa(n int) string {
	return strconv.Itoa(n)
}

func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/openapi.json", h.handleOpenAPI)

	mux.HandleFunc("GET /api/v1/info", h.authenticate(ScopeInfoRead, h.handleInfo))
	mux.HandleFunc("GET /api/v1/nodes", h.authenticate(ScopeNodesRead, h.handleNodes))
	mux.HandleFunc("GET /api/v1/inbounds", h.authenticate(ScopeInboundsRead, h.handleInbounds))
	mux.HandleFunc("GET /api/v1/tunnels", h.authenticate(ScopeTunnelsRead, h.handleTunnels))

	mux.HandleFunc("GET /api/v1/clients", h.authenticate(ScopeClientsRead, h.handleListClients))
	mux.HandleFunc("POST /api/v1/clients", h.authenticate(ScopeClientsWrite, h.handleCreateClient))
	mux.HandleFunc("GET /api/v1/clients/by-name/{name}", h.authenticate(ScopeClientsRead, h.handleGetClientByName))
	mux.HandleFunc("GET /api/v1/clients/{id}", h.authenticate(ScopeClientsRead, h.handleGetClient))
	mux.HandleFunc("GET /api/v1/clients/{id}/{action}", h.authenticate(ScopeClientsRead, h.handleClientAction))
	mux.HandleFunc("PATCH /api/v1/clients/{id}", h.authenticate(ScopeClientsWrite, h.handleUpdateClient))
	mux.HandleFunc("POST /api/v1/clients/{id}/reset-traffic", h.authenticate(ScopeClientsWrite, h.handleResetTraffic))
	mux.HandleFunc("POST /api/v1/clients/{id}/toggle", h.authenticate(ScopeClientsWrite, h.handleToggleClient))
	mux.HandleFunc("DELETE /api/v1/clients/{id}", h.authenticate(ScopeClientsWrite, h.handleDeleteClient))

	mux.HandleFunc("GET /api/v1/admins", h.authenticate(ScopeAdminsWrite, h.handleListAdmins))
	mux.HandleFunc("POST /api/v1/admins", h.authenticate(ScopeAdminsWrite, h.handleCreateAdmin))
	mux.HandleFunc("PATCH /api/v1/admins/{id}", h.authenticate(ScopeAdminsWrite, h.handleUpdateAdmin))
}

func decodeBody(r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

type clientView struct {
	ID                int64      `json:"id"`
	Name              string     `json:"name"`
	AdminID           int64      `json:"admin_id"`
	InboundID         int64      `json:"inbound_id"`
	InboundTag        string     `json:"inbound_tag"`
	Protocol          string     `json:"protocol"`
	NodeID            int64      `json:"node_id"`
	NodeName          string     `json:"node_name"`
	SubToken          string     `json:"sub_token"`
	SubURL            string     `json:"sub_url"`
	Status            string     `json:"status"`
	Enabled           bool       `json:"enabled"`
	Online            bool       `json:"online"`
	TrafficLimitBytes int64      `json:"traffic_limit_bytes"`
	TrafficUsedBytes  int64      `json:"traffic_used_bytes"`
	RemainingBytes    int64      `json:"remaining_bytes"`
	ExpiryTime        *time.Time `json:"expiry_time"`
	RemainingDays     int64      `json:"remaining_days"`
	OnHold            bool       `json:"on_hold"`
	OnHoldDurationSec int64      `json:"on_hold_duration_sec"`
	MaxDevices        int        `json:"max_devices"`
	CreatedAt         time.Time  `json:"created_at"`
}

func (h *Handler) toClientView(ctx context.Context, c *models.Client) clientView {
	now := time.Now().UTC()
	return clientView{
		ID:                c.ID,
		Name:              c.EmailOrName,
		AdminID:           c.AdminID,
		InboundID:         c.InboundID,
		InboundTag:        c.InboundTag,
		Protocol:          c.InboundProtocol,
		NodeID:            c.NodeID,
		NodeName:          c.NodeName,
		SubToken:          c.SubToken,
		SubURL:            subserver.SubLink(ctx, h.deps.Store, h.deps.Config, c.SubToken),
		Status:            c.Status(now),
		Enabled:           c.Enabled,
		Online:            c.Online,
		TrafficLimitBytes: c.TrafficLimitBytes,
		TrafficUsedBytes:  c.TrafficUsedBytes,
		RemainingBytes:    c.RemainingBytes(),
		ExpiryTime:        c.ExpiryTime,
		RemainingDays:     c.RemainingDays(now),
		OnHold:            c.OnHold,
		OnHoldDurationSec: c.OnHoldDurationSec,
		MaxDevices:        c.MaxDevices,
		CreatedAt:         c.CreatedAt,
	}
}

func (h *Handler) handleInfo(w http.ResponseWriter, r *http.Request, p *principal) {
	ctx := r.Context()
	var scopeAdmin int64
	if !p.isSuper() {
		scopeAdmin = p.admin.ID
	}
	totalUsers, onlineUsers, deleted, traffic, err := h.deps.Store.GetDashboardTotals(ctx, scopeAdmin)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load totals")
		return
	}
	nodes, err := h.deps.Store.ListNodes(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load nodes")
		return
	}
	panels, _ := h.deps.Store.ListNodePanels(ctx)
	tunnels, _ := h.deps.Store.ListTunnels(ctx, 0)

	servers := make([]map[string]any, 0, len(nodes))
	nodesOnline := 0
	nodesTotal := 0
	for _, n := range nodes {
		if !p.allowsNode(n.ID) {
			continue
		}
		nodesTotal++
		if n.Status == "online" {
			nodesOnline++
		}
		servers = append(servers, map[string]any{
			"id":          n.ID,
			"name":        n.Name,
			"role":        n.NodeRole,
			"status":      n.Status,
			"cpu_usage":   n.CPUUsage,
			"ram_usage":   n.RAMUsage,
			"disk_usage":  n.DiskUsage,
			"net_rx_rate": n.NetRxRate,
			"net_tx_rate": n.NetTxRate,
		})
	}
	panelsOnline := 0
	panelTotal := 0
	if p.isSuper() {
		for _, np := range panels {
			panelTotal++
			if np.Status == models.PanelStatusOnline {
				panelsOnline++
			}
		}
	}
	up, degraded, down := 0, 0, 0
	for _, t := range tunnels {
		if !p.allowsNode(t.IranNodeID) && !p.allowsNode(t.ForeignNodeID) {
			continue
		}
		switch t.Status {
		case "up":
			up++
		case "degraded":
			degraded++
		default:
			down++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":             config.Version,
		"total_users":         totalUsers,
		"online_users":        onlineUsers,
		"deleted_clients":     deleted,
		"total_traffic_bytes": traffic,
		"nodes_total":         nodesTotal,
		"nodes_online":        nodesOnline,
		"node_panels_total":   panelTotal,
		"node_panels_online":  panelsOnline,
		"tunnels":             map[string]int{"up": up, "degraded": degraded, "down": down},
		"servers":             servers,
		"scope":               map[string]any{"admin_id": p.admin.ID, "role": p.admin.Role},
	})
}

func (h *Handler) handleNodes(w http.ResponseWriter, r *http.Request, p *principal) {
	ctx := r.Context()
	nodes, err := h.deps.Store.ListNodes(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load nodes")
		return
	}
	mix := make([]models.Node, 0)
	mixel := make([]models.Node, 0)
	for _, n := range nodes {
		if !p.allowsNode(n.ID) {
			continue
		}
		n.CertFingerprint = ""
		n.ErrorLogs = nil
		if n.NodeRole == models.NodeRoleMixel {
			mixel = append(mixel, n)
		} else {
			mix = append(mix, n)
		}
	}
	panels := make([]models.NodePanel, 0)
	if p.isSuper() {
		list, err := h.deps.Store.ListNodePanels(ctx)
		if err == nil {
			panels = list
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_mix":    mix,
		"mixel":       mixel,
		"node_panels": panels,
	})
}

func (h *Handler) handleInbounds(w http.ResponseWriter, r *http.Request, p *principal) {
	list, err := h.deps.Store.ListInbounds(r.Context(), 0)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load inbounds")
		return
	}
	out := make([]map[string]any, 0, len(list))
	for i := range list {
		inb := list[i]
		if !p.allowsInbound(&inb) {
			continue
		}
		out = append(out, map[string]any{
			"id":            inb.ID,
			"tag":           inb.Tag,
			"protocol":      inb.Protocol,
			"engine":        inb.Engine,
			"node_id":       inb.NodeID,
			"node_name":     inb.NodeName,
			"listen_port":   inb.ListenPort,
			"enabled":       inb.Enabled,
			"client_count":  inb.ClientCount,
			"active_clients": inb.ClientCount,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"inbounds": out})
}

func (h *Handler) handleTunnels(w http.ResponseWriter, r *http.Request, p *principal) {
	list, err := h.deps.Store.ListTunnels(r.Context(), 0)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load tunnels")
		return
	}
	out := make([]models.Tunnel, 0, len(list))
	for _, t := range list {
		if !p.allowsNode(t.IranNodeID) && !p.allowsNode(t.ForeignNodeID) {
			continue
		}
		out = append(out, t)
	}
	writeJSON(w, http.StatusOK, map[string]any{"tunnels": out})
}

func parseID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

func (h *Handler) loadOwnedClient(w http.ResponseWriter, r *http.Request, p *principal) (*models.Client, bool) {
	id, ok := parseID(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid client id")
		return nil, false
	}
	c, err := h.deps.Store.GetClientByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "client not found")
			return nil, false
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load client")
		return nil, false
	}
	if !p.isSuper() && c.AdminID != p.admin.ID {
		writeError(w, http.StatusNotFound, "not_found", "client not found")
		return nil, false
	}
	return c, true
}

func (h *Handler) handleListClients(w http.ResponseWriter, r *http.Request, p *principal) {
	q := r.URL.Query()
	filter := database.ClientFilter{Status: q.Get("status"), Search: q.Get("search")}
	if raw := q.Get("node_id"); raw != "" {
		filter.NodeID, _ = strconv.ParseInt(raw, 10, 64)
	}
	if raw := q.Get("inbound_id"); raw != "" {
		filter.InboundID, _ = strconv.ParseInt(raw, 10, 64)
	}
	if !p.isSuper() {
		filter.AdminID = p.admin.ID
	}
	list, err := h.deps.Store.ListClients(r.Context(), filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load clients")
		return
	}
	total := len(list)
	limit, offset := 100, 0
	if v, err := strconv.Atoi(q.Get("limit")); err == nil && v > 0 && v <= 1000 {
		limit = v
	}
	if v, err := strconv.Atoi(q.Get("offset")); err == nil && v > 0 {
		offset = v
	}
	if offset > total {
		offset = total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	views := make([]clientView, 0, end-offset)
	for i := offset; i < end; i++ {
		views = append(views, h.toClientView(r.Context(), &list[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": views, "total": total, "limit": limit, "offset": offset})
}

func (h *Handler) handleGetClient(w http.ResponseWriter, r *http.Request, p *principal) {
	c, ok := h.loadOwnedClient(w, r, p)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"client": h.toClientView(r.Context(), c)})
}

func (h *Handler) handleGetClientByName(w http.ResponseWriter, r *http.Request, p *principal) {
	var scopeAdmin int64
	if !p.isSuper() {
		scopeAdmin = p.admin.ID
	}
	c, err := h.deps.Store.GetClientByName(r.Context(), r.PathValue("name"), scopeAdmin)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "client not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"client": h.toClientView(r.Context(), c)})
}

func (h *Handler) handleClientAction(w http.ResponseWriter, r *http.Request, p *principal) {
	if r.PathValue("action") != "export" {
		writeError(w, http.StatusNotFound, "not_found", "endpoint not found")
		return
	}
	c, ok := h.loadOwnedClient(w, r, p)
	if !ok {
		return
	}
	ctx := r.Context()
	if h.deps.Export == nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "export is unavailable")
		return
	}
	res, err := h.deps.Export(ctx, c)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to build export")
		return
	}
	subURL := subserver.SubLink(ctx, h.deps.Store, h.deps.Config, c.SubToken)
	shareURIs := make([]string, 0)
	confFiles := make([]map[string]string, 0)
	qrs := make([]map[string]string, 0)
	for _, item := range res.Configs {
		switch {
		case item.ShareURI != "":
			shareURIs = append(shareURIs, item.ShareURI)
			qrs = append(qrs, map[string]string{"label": item.Label, "payload": item.ShareURI})
		case strings.HasSuffix(strings.ToLower(item.Filename), ".conf"):
			confFiles = append(confFiles, map[string]string{"label": item.Label, "filename": item.Filename, "content": item.Content})
			qrs = append(qrs, map[string]string{"label": item.Label, "payload": item.Content})
		default:
			confFiles = append(confFiles, map[string]string{"label": item.Label, "filename": item.Filename, "content": item.Content})
		}
	}
	qrs = append([]map[string]string{{"label": "subscription", "payload": subURL}}, qrs...)
	writeJSON(w, http.StatusOK, map[string]any{
		"client_id":    c.ID,
		"protocol":     res.Protocol,
		"sub_url":      subURL,
		"sub_page_url": subURL + "?format=html",
		"share_uris":   shareURIs,
		"conf_files":   confFiles,
		"configs":      res.Configs,
		"primary_uri":  res.PrimaryURI,
		"qr_payloads":  qrs,
	})
}

type createClientBody struct {
	InboundID         int64   `json:"inbound_id"`
	Name              string  `json:"name"`
	TrafficLimitBytes int64   `json:"traffic_limit_bytes"`
	ExpiryTime        string  `json:"expiry_time"`
	OnHold            bool    `json:"on_hold"`
	OnHoldDurationSec int64   `json:"on_hold_duration_sec"`
	MaxDevices        int     `json:"max_devices"`
	Enabled           *bool   `json:"enabled"`
	RemoteBinding     *struct {
		NodePanelID     int64  `json:"node_panel_id"`
		RemoteInboundID string `json:"remote_inbound_id"`
	} `json:"remote_binding"`
}

func (h *Handler) checkResellerQuota(ctx context.Context, admin *models.Admin, inb *models.Inbound) error {
	if admin.ExpiresAt != nil && time.Now().UTC().After(*admin.ExpiresAt) {
		return errors.New("reseller account has expired")
	}
	if admin.TrafficLimitBytes > 0 && admin.TrafficUsedBytes >= admin.TrafficLimitBytes {
		return errors.New("reseller traffic quota exhausted")
	}
	if !admin.Permissions.CanCreateClient {
		return errors.New("reseller cannot create clients")
	}
	if admin.MaxClients > 0 {
		count, err := h.deps.Store.CountAdminActiveClients(ctx, admin.ID)
		if err != nil {
			return errors.New("failed to verify reseller client quota")
		}
		if count >= admin.MaxClients {
			return errors.New("reseller max_clients quota reached")
		}
	}
	if len(admin.Permissions.AllowedNodes) > 0 {
		found := false
		for _, id := range admin.Permissions.AllowedNodes {
			if id == inb.NodeID {
				found = true
				break
			}
		}
		if !found {
			return errors.New("reseller is not permitted on this node")
		}
	}
	if len(admin.Permissions.AllowedInbounds) > 0 {
		found := false
		for _, id := range admin.Permissions.AllowedInbounds {
			if id == inb.ID {
				found = true
				break
			}
		}
		if !found {
			return errors.New("reseller is not permitted on this inbound")
		}
	}
	return nil
}

func (h *Handler) handleCreateClient(w http.ResponseWriter, r *http.Request, p *principal) {
	ctx := r.Context()
	var req createClientBody
	if err := decodeBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "invalid request body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.InboundID <= 0 || req.Name == "" {
		writeError(w, http.StatusBadRequest, "invalid_body", "inbound_id and name are required")
		return
	}
	inb, err := h.deps.Store.GetInboundByID(ctx, req.InboundID)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "inbound not found")
		return
	}
	if !p.allowsInbound(inb) {
		writeError(w, http.StatusNotFound, "not_found", "inbound not found")
		return
	}
	if !p.isSuper() {
		if err := h.checkResellerQuota(ctx, p.admin, inb); err != nil {
			writeError(w, http.StatusForbidden, "quota_exceeded", err.Error())
			return
		}
	}
	if req.TrafficLimitBytes < 0 {
		writeError(w, http.StatusBadRequest, "invalid_body", "traffic_limit_bytes must be 0 or positive")
		return
	}
	maxDevices := req.MaxDevices
	if maxDevices <= 0 {
		maxDevices = 1
	}
	if maxDevices > 10 {
		maxDevices = 10
	}
	var expiry *time.Time
	if !req.OnHold && strings.TrimSpace(req.ExpiryTime) != "" {
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(req.ExpiryTime))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_body", "expiry_time must be RFC3339")
			return
		}
		utc := t.UTC()
		expiry = &utc
	}
	if !p.isSuper() && p.admin.ExpiresAt != nil && expiry != nil && expiry.After(*p.admin.ExpiresAt) {
		writeError(w, http.StatusForbidden, "quota_exceeded", "client expiry exceeds the reseller expiry limit")
		return
	}
	if !p.isSuper() && p.admin.ExpiresAt != nil && expiry == nil && !req.OnHold {
		writeError(w, http.StatusForbidden, "quota_exceeded", "an expiry_time within the reseller expiry limit is required")
		return
	}
	if h.deps.GenerateClientConfig == nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "client generation is unavailable")
		return
	}
	existing, _ := h.deps.Store.ListClients(ctx, database.ClientFilter{InboundID: inb.ID})
	cfgJSON, err := h.deps.GenerateClientConfig(inb, req.Name, maxDevices, existing)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to generate client credentials")
		return
	}
	token, err := crypto.RandomTokenHex(16)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to generate subscription token")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	id, err := h.deps.Store.CreateClient(ctx, &models.Client{
		AdminID:           p.admin.ID,
		InboundID:         inb.ID,
		EmailOrName:       req.Name,
		SubToken:          token,
		ConfigJSON:        cfgJSON,
		TrafficLimitBytes: req.TrafficLimitBytes,
		ExpiryTime:        expiry,
		OnHold:            req.OnHold,
		OnHoldDurationSec: req.OnHoldDurationSec,
		MaxDevices:        maxDevices,
		Enabled:           enabled,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to create client")
		return
	}
	created, err := h.deps.Store.GetClientByID(ctx, id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load created client")
		return
	}
	if h.deps.PushSync != nil {
		h.deps.PushSync(ctx, inb.NodeID)
	}

	response := map[string]any{"client": h.toClientView(ctx, created)}
	if req.RemoteBinding != nil && req.RemoteBinding.NodePanelID > 0 {
		if !p.isSuper() && !p.admin.Permissions.CanManageNodes && !p.admin.Permissions.CanCreateClient {
			response["remote_binding_error"] = "reseller cannot bind remote panels"
		} else if h.deps.BindRemote == nil {
			response["remote_binding_error"] = "remote binding is unavailable"
		} else if err := h.deps.BindRemote(ctx, p.admin, created.ID, req.RemoteBinding.NodePanelID, req.RemoteBinding.RemoteInboundID, req.Name, req.TrafficLimitBytes, expiry, maxDevices); err != nil {
			response["remote_binding_error"] = err.Error()
		} else {
			response["remote_binding"] = "linked"
		}
	}
	h.deps.Events.Publish(events.Event{
		Type:    events.ClientCreated,
		Key:     fmt.Sprintf("client-%d", created.ID),
		Title:   "Client created",
		Message: fmt.Sprintf("Client %s created via API", created.EmailOrName),
		Data:    map[string]any{"client_id": created.ID, "name": created.EmailOrName, "admin_id": p.admin.ID, "inbound_id": inb.ID},
	})
	writeJSON(w, http.StatusCreated, response)
}

type updateClientBody struct {
	Name              *string `json:"name"`
	TrafficLimitBytes *int64  `json:"traffic_limit_bytes"`
	ExpiryTime        *string `json:"expiry_time"`
	OnHold            *bool   `json:"on_hold"`
	OnHoldDurationSec *int64  `json:"on_hold_duration_sec"`
	MaxDevices        *int    `json:"max_devices"`
	Enabled           *bool   `json:"enabled"`
}

func (h *Handler) requireClientPermission(w http.ResponseWriter, p *principal, edit bool, del bool) bool {
	if p.isSuper() {
		return true
	}
	if del && !p.admin.Permissions.CanDeleteClient {
		writeError(w, http.StatusForbidden, "forbidden", "reseller cannot delete clients")
		return false
	}
	if edit && !p.admin.Permissions.CanEditClient {
		writeError(w, http.StatusForbidden, "forbidden", "reseller cannot edit clients")
		return false
	}
	return true
}

func (h *Handler) resellerActive(w http.ResponseWriter, p *principal) bool {
	if p.isSuper() {
		return true
	}
	if p.admin.ExpiresAt != nil && time.Now().UTC().After(*p.admin.ExpiresAt) {
		writeError(w, http.StatusForbidden, "quota_exceeded", "reseller account has expired")
		return false
	}
	if p.admin.TrafficLimitBytes > 0 && p.admin.TrafficUsedBytes >= p.admin.TrafficLimitBytes {
		writeError(w, http.StatusForbidden, "quota_exceeded", "reseller traffic quota exhausted")
		return false
	}
	return true
}

func (h *Handler) handleUpdateClient(w http.ResponseWriter, r *http.Request, p *principal) {
	if !h.requireClientPermission(w, p, true, false) {
		return
	}
	c, ok := h.loadOwnedClient(w, r, p)
	if !ok {
		return
	}
	var req updateClientBody
	if err := decodeBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "invalid request body")
		return
	}
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		c.EmailOrName = strings.TrimSpace(*req.Name)
	}
	if req.TrafficLimitBytes != nil {
		if *req.TrafficLimitBytes < 0 {
			writeError(w, http.StatusBadRequest, "invalid_body", "traffic_limit_bytes must be 0 or positive")
			return
		}
		c.TrafficLimitBytes = *req.TrafficLimitBytes
	}
	if req.ExpiryTime != nil {
		raw := strings.TrimSpace(*req.ExpiryTime)
		if raw == "" {
			c.ExpiryTime = nil
		} else {
			t, err := time.Parse(time.RFC3339, raw)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid_body", "expiry_time must be RFC3339")
				return
			}
			utc := t.UTC()
			if !p.isSuper() && p.admin.ExpiresAt != nil && utc.After(*p.admin.ExpiresAt) {
				writeError(w, http.StatusForbidden, "quota_exceeded", "client expiry exceeds the reseller expiry limit")
				return
			}
			c.ExpiryTime = &utc
		}
	}
	if req.OnHold != nil {
		c.OnHold = *req.OnHold
	}
	if req.OnHoldDurationSec != nil {
		c.OnHoldDurationSec = *req.OnHoldDurationSec
	}
	if req.MaxDevices != nil && *req.MaxDevices > 0 && *req.MaxDevices <= 10 {
		c.MaxDevices = *req.MaxDevices
	}
	if req.Enabled != nil {
		if *req.Enabled && !h.resellerActive(w, p) {
			return
		}
		c.Enabled = *req.Enabled
	}
	if err := h.deps.Store.UpdateClient(r.Context(), c); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to update client")
		return
	}
	updated, err := h.deps.Store.GetClientByID(r.Context(), c.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to reload client")
		return
	}
	if h.deps.PushSync != nil {
		h.deps.PushSync(r.Context(), updated.NodeID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"client": h.toClientView(r.Context(), updated)})
}

func (h *Handler) handleResetTraffic(w http.ResponseWriter, r *http.Request, p *principal) {
	if !h.requireClientPermission(w, p, true, false) {
		return
	}
	c, ok := h.loadOwnedClient(w, r, p)
	if !ok {
		return
	}
	if err := h.deps.Store.ResetClientTraffic(r.Context(), c.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to reset traffic")
		return
	}
	if h.deps.PushSync != nil {
		h.deps.PushSync(r.Context(), c.NodeID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "reset"})
}

func (h *Handler) handleToggleClient(w http.ResponseWriter, r *http.Request, p *principal) {
	if !h.requireClientPermission(w, p, true, false) {
		return
	}
	c, ok := h.loadOwnedClient(w, r, p)
	if !ok {
		return
	}
	next := !c.Enabled
	if next && !h.resellerActive(w, p) {
		return
	}
	if err := h.deps.Store.SetClientEnabled(r.Context(), c.ID, next); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to toggle client")
		return
	}
	if h.deps.PushSync != nil {
		h.deps.PushSync(r.Context(), c.NodeID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": next})
}

func (h *Handler) handleDeleteClient(w http.ResponseWriter, r *http.Request, p *principal) {
	if !h.requireClientPermission(w, p, false, true) {
		return
	}
	c, ok := h.loadOwnedClient(w, r, p)
	if !ok {
		return
	}
	if err := h.deps.Store.SoftDeleteClient(r.Context(), c.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to delete client")
		return
	}
	if h.deps.PushSync != nil {
		h.deps.PushSync(r.Context(), c.NodeID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

func (h *Handler) requireSuper(w http.ResponseWriter, p *principal) bool {
	if !p.isSuper() {
		writeError(w, http.StatusForbidden, "super_admin_required", "this endpoint requires an API key owned by the super admin")
		return false
	}
	return true
}

func (h *Handler) handleListAdmins(w http.ResponseWriter, r *http.Request, p *principal) {
	if !h.requireSuper(w, p) {
		return
	}
	admins, err := h.deps.Store.ListAdmins(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to list admins")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"admins": admins})
}

type createAdminBody struct {
	Username          string                  `json:"username"`
	Password          string                  `json:"password"`
	CustomPath        string                  `json:"custom_path"`
	Permissions       models.AdminPermissions `json:"permissions"`
	TrafficLimitBytes int64                   `json:"traffic_limit_bytes"`
	MaxClients        int64                   `json:"max_clients"`
	ExpiresAt         *string                 `json:"expires_at"`
	Enabled           *bool                   `json:"enabled"`
}

func parseExpiry(raw *string) (*time.Time, error) {
	if raw == nil || strings.TrimSpace(*raw) == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(*raw))
	if err != nil {
		return nil, errors.New("expires_at must be RFC3339")
	}
	utc := t.UTC()
	return &utc, nil
}

func (h *Handler) handleCreateAdmin(w http.ResponseWriter, r *http.Request, p *principal) {
	if !h.requireSuper(w, p) {
		return
	}
	var req createAdminBody
	if err := decodeBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "invalid request body")
		return
	}
	username := strings.TrimSpace(req.Username)
	if len(username) < 3 || len(username) > 64 {
		writeError(w, http.StatusBadRequest, "invalid_body", "username must be between 3 and 64 characters")
		return
	}
	customPath, err := config.NormalizeCustomPath(req.CustomPath)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", err.Error())
		return
	}
	if req.TrafficLimitBytes < 0 || req.MaxClients < 0 {
		writeError(w, http.StatusBadRequest, "invalid_body", "quota limits must be 0 (unlimited) or positive")
		return
	}
	hash, err := crypto.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", err.Error())
		return
	}
	expiry, err := parseExpiry(req.ExpiresAt)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", err.Error())
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	if req.Permissions.AllowedNodes == nil {
		req.Permissions.AllowedNodes = []int64{}
	}
	if req.Permissions.AllowedInbounds == nil {
		req.Permissions.AllowedInbounds = []int64{}
	}
	id, err := h.deps.Store.CreateAdmin(r.Context(), &models.Admin{
		Username:          username,
		PasswordHash:      hash,
		Role:              models.RoleReseller,
		CustomPath:        customPath,
		Permissions:       req.Permissions,
		TrafficLimitBytes: req.TrafficLimitBytes,
		MaxClients:        req.MaxClients,
		ExpiresAt:         expiry,
		Enabled:           enabled,
	})
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, "conflict", "username or custom path already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to create admin")
		return
	}
	created, err := h.deps.Store.GetAdminByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load created admin")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"admin": created})
}

type updateAdminBody struct {
	CustomPath        *string                  `json:"custom_path"`
	Permissions       *models.AdminPermissions `json:"permissions"`
	TrafficLimitBytes *int64                   `json:"traffic_limit_bytes"`
	MaxClients        *int64                   `json:"max_clients"`
	ExpiresAt         *string                  `json:"expires_at"`
	Enabled           *bool                    `json:"enabled"`
	Password          *string                  `json:"password"`
}

func (h *Handler) handleUpdateAdmin(w http.ResponseWriter, r *http.Request, p *principal) {
	if !h.requireSuper(w, p) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid admin id")
		return
	}
	admin, err := h.deps.Store.GetAdminByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "admin not found")
		return
	}
	if admin.Role == models.RoleSuperAdmin {
		writeError(w, http.StatusForbidden, "forbidden", "the super admin cannot be modified through the API")
		return
	}
	var req updateAdminBody
	if err := decodeBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "invalid request body")
		return
	}
	if req.CustomPath != nil {
		cp, err := config.NormalizeCustomPath(*req.CustomPath)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_body", err.Error())
			return
		}
		admin.CustomPath = cp
	}
	if req.Permissions != nil {
		admin.Permissions = *req.Permissions
		if admin.Permissions.AllowedNodes == nil {
			admin.Permissions.AllowedNodes = []int64{}
		}
		if admin.Permissions.AllowedInbounds == nil {
			admin.Permissions.AllowedInbounds = []int64{}
		}
	}
	if req.TrafficLimitBytes != nil {
		if *req.TrafficLimitBytes < 0 {
			writeError(w, http.StatusBadRequest, "invalid_body", "traffic_limit_bytes must be 0 or positive")
			return
		}
		admin.TrafficLimitBytes = *req.TrafficLimitBytes
	}
	if req.MaxClients != nil {
		if *req.MaxClients < 0 {
			writeError(w, http.StatusBadRequest, "invalid_body", "max_clients must be 0 or positive")
			return
		}
		admin.MaxClients = *req.MaxClients
	}
	if req.ExpiresAt != nil {
		expiry, err := parseExpiry(req.ExpiresAt)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_body", err.Error())
			return
		}
		admin.ExpiresAt = expiry
	}
	if req.Enabled != nil {
		admin.Enabled = *req.Enabled
	}
	if err := h.deps.Store.UpdateAdmin(r.Context(), admin); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, "conflict", "custom path already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to update admin")
		return
	}
	if req.Password != nil && *req.Password != "" {
		hash, err := crypto.HashPassword(*req.Password)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_body", err.Error())
			return
		}
		if err := h.deps.Store.UpdateAdminPassword(r.Context(), admin.ID, hash); err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "failed to update password")
			return
		}
	}
	updated, err := h.deps.Store.GetAdminByID(r.Context(), admin.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to reload admin")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"admin": updated})
}

var _ = url.QueryEscape
