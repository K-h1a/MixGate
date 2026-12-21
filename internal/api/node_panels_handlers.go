package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/integrations/mixgatefed"
	"mixgate/internal/integrations/threexui"
	"mixgate/internal/models"
	"mixgate/internal/netsec"
	"mixgate/internal/panelpoller"
)

type nodePanelRequest struct {
	Name               string `json:"name"`
	PanelType          string `json:"panel_type"`
	BaseURL            string `json:"base_url"`
	BasePath           string `json:"base_path"`
	PublicHost         string `json:"public_host"`
	AuthMode           string `json:"auth_mode"`
	Token              string `json:"token"`
	Username           string `json:"username"`
	Password           string `json:"password"`
	TOTPSecret         string `json:"totp_secret"`
	TLSMode            string `json:"tls_mode"`
	PinnedSHA256       string `json:"pinned_sha256"`
	TLSCertFingerprint string `json:"tls_cert_fingerprint"`
	PermissionLevel    string `json:"permission_level"`
	APIGeneration      string `json:"api_generation"`
	Enabled            *bool  `json:"enabled"`
}

type unifiedRemoteInbound struct {
	ID          string `json:"id"`
	NodeName    string `json:"node_name,omitempty"`
	Tag         string `json:"tag"`
	Remark      string `json:"remark"`
	Protocol    string `json:"protocol"`
	Port        int    `json:"port"`
	ClientCount int    `json:"client_count"`
	Enabled     bool   `json:"enabled"`
}

type unifiedRemoteClient struct {
	ID                string `json:"id"`
	ClientKey         string `json:"client_key"`
	InboundID         string `json:"inbound_id"`
	InboundTag        string `json:"inbound_tag"`
	Protocol          string `json:"protocol"`
	Email             string `json:"email"`
	TrafficLimitBytes int64  `json:"traffic_limit_bytes"`
	TrafficUsedBytes  int64  `json:"traffic_used_bytes"`
	ExpiryTimeMs      int64  `json:"expiry_time_ms"`
	Online            bool   `json:"online"`
	Enabled           bool   `json:"enabled"`
}

func normalizeNodePanelInput(req *nodePanelRequest, opts netsec.Options) error {
	req.Name = strings.TrimSpace(req.Name)
	req.PanelType = strings.ToLower(strings.TrimSpace(req.PanelType))
	req.BaseURL = strings.TrimSpace(req.BaseURL)
	req.BasePath = strings.TrimSpace(req.BasePath)
	req.PublicHost = strings.TrimSpace(req.PublicHost)
	req.AuthMode = strings.ToLower(strings.TrimSpace(req.AuthMode))
	req.TLSMode = strings.ToLower(strings.TrimSpace(req.TLSMode))
	if strings.TrimSpace(req.PinnedSHA256) == "" && strings.TrimSpace(req.TLSCertFingerprint) != "" {
		req.PinnedSHA256 = req.TLSCertFingerprint
	}
	req.PinnedSHA256 = mixgatefed.NormalizeSHA256(req.PinnedSHA256)
	req.PermissionLevel = strings.ToLower(strings.TrimSpace(req.PermissionLevel))
	req.APIGeneration = strings.ToLower(strings.TrimSpace(req.APIGeneration))

	if req.PanelType != models.PanelTypeMixGate && req.PanelType != models.PanelType3xUI {
		return errors.New("panel_type must be 'mixgate' or '3xui'")
	}
	if err := mixgatefed.ValidateRemotePanelURLWithOptions(req.BaseURL, opts); err != nil {
		return err
	}
	if req.TLSMode == "" {
		if req.PinnedSHA256 != "" {
			req.TLSMode = models.TLSModePin
		} else {
			req.TLSMode = models.TLSModeVerify
		}
	}
	if req.TLSMode != models.TLSModeVerify && req.TLSMode != models.TLSModePin {
		return errors.New("tls_mode must be verify or pin (insecure skip is disallowed)")
	}
	if req.TLSMode == models.TLSModePin && len(req.PinnedSHA256) != 64 {
		return errors.New("pinned_sha256 must be a 64-character SHA-256 hex digest when tls_mode is pin")
	}
	if req.PermissionLevel == "" {
		req.PermissionLevel = models.PermReadOnly
	}
	if !isValidPermissionLevel(req.PermissionLevel) {
		return errors.New("invalid permission_level")
	}
	if req.PanelType == models.PanelTypeMixGate {
		req.AuthMode = models.PanelAuthFederationKey
		req.APIGeneration = models.APIGenAuto
	} else {
		if req.AuthMode == "" {
			req.AuthMode = models.PanelAuthBearer
		}
		if req.AuthMode != models.PanelAuthBearer && req.AuthMode != models.PanelAuthCookie {
			return errors.New("3x-ui auth_mode must be bearer_token or cookie_login")
		}
		if req.APIGeneration == "" {
			req.APIGeneration = models.APIGenAuto
		}
		if req.APIGeneration != models.APIGenAuto && req.APIGeneration != models.APIGenV3Modern && req.APIGeneration != models.APIGenV2Legacy {
			return errors.New("api_generation must be auto, v3_modern, or v2_legacy")
		}
	}
	return nil
}

func (s *Server) handleListNodePanels(w http.ResponseWriter, r *http.Request) {
	panels, err := s.store.ListNodePanels(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load node panels")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"panels": panels})
}

func (s *Server) handleCreateNodePanel(w http.ResponseWriter, r *http.Request) {
	var req nodePanelRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid node panel payload")
		return
	}
	if err := normalizeNodePanelInput(&req, s.netsecOptions()); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}

	creds := models.NodePanelCredentials{
		Token:      strings.TrimSpace(req.Token),
		Username:   strings.TrimSpace(req.Username),
		Password:   req.Password,
		TOTPSecret: strings.TrimSpace(req.TOTPSecret),
	}
	encCreds, err := s.store.EncryptPanelCredentials(creds)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to encrypt panel credentials")
		return
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	panel := &models.NodePanel{
		Name:            req.Name,
		PanelType:       req.PanelType,
		BaseURL:         req.BaseURL,
		BasePath:        req.BasePath,
		PublicHost:      req.PublicHost,
		AuthMode:        req.AuthMode,
		CredentialsEnc:  encCreds,
		TLSMode:         req.TLSMode,
		PinnedSHA256:    req.PinnedSHA256,
		PermissionLevel: req.PermissionLevel,
		APIGeneration:   req.APIGeneration,
		Status:          models.PanelStatusOffline,
		Enabled:         enabled,
	}

	id, err := s.store.CreateNodePanel(r.Context(), panel)
	if err != nil {
		writeError(w, http.StatusConflict, "failed to create node panel (duplicate name?): "+err.Error())
		return
	}

	created, err := s.store.GetNodePanelByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reload node panel")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"panel": created})
}

func (s *Server) handleUpdateNodePanel(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid node panel id")
		return
	}
	existing, err := s.store.GetNodePanelByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node panel not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load node panel")
		return
	}

	var req nodePanelRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid update payload")
		return
	}

	if req.Name == "" {
		req.Name = existing.Name
	}
	if req.PanelType == "" {
		req.PanelType = existing.PanelType
	}
	if req.BaseURL == "" {
		req.BaseURL = existing.BaseURL
	}
	if req.AuthMode == "" {
		req.AuthMode = existing.AuthMode
	}
	if req.TLSMode == "" {
		req.TLSMode = existing.TLSMode
	}
	if req.TLSMode == models.TLSModePin && req.PinnedSHA256 == "" {
		req.PinnedSHA256 = existing.PinnedSHA256
	}
	if req.PermissionLevel == "" {
		req.PermissionLevel = existing.PermissionLevel
	}
	if req.APIGeneration == "" {
		req.APIGeneration = existing.APIGeneration
	}

	if err := normalizeNodePanelInput(&req, s.netsecOptions()); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	oldCreds, _ := s.store.DecryptPanelCredentials(existing.CredentialsEnc)
	newCreds := oldCreds
	if strings.TrimSpace(req.Token) != "" {
		newCreds.Token = strings.TrimSpace(req.Token)
	}
	if strings.TrimSpace(req.Username) != "" {
		newCreds.Username = strings.TrimSpace(req.Username)
	}
	if req.Password != "" {
		newCreds.Password = req.Password
	}
	if strings.TrimSpace(req.TOTPSecret) != "" {
		newCreds.TOTPSecret = strings.TrimSpace(req.TOTPSecret)
	}

	encCreds, err := s.store.EncryptPanelCredentials(newCreds)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to encrypt panel credentials")
		return
	}

	existing.Name = req.Name
	existing.PanelType = req.PanelType
	existing.BaseURL = req.BaseURL
	existing.BasePath = req.BasePath
	existing.PublicHost = req.PublicHost
	existing.AuthMode = req.AuthMode
	existing.CredentialsEnc = encCreds
	existing.TLSMode = req.TLSMode
	existing.PinnedSHA256 = req.PinnedSHA256
	existing.PermissionLevel = req.PermissionLevel
	existing.APIGeneration = req.APIGeneration
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}

	if err := s.store.UpdateNodePanel(r.Context(), existing); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update node panel")
		return
	}
	updated, err := s.store.GetNodePanelByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reload node panel")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"panel": updated})
}

func (s *Server) handleDeleteNodePanel(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid node panel id")
		return
	}
	if err := s.store.DeleteNodePanel(r.Context(), id); err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node panel not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete node panel")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

func (s *Server) handleTestNodePanelDraft(w http.ResponseWriter, r *http.Request) {
	var req nodePanelRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid test payload")
		return
	}
	if err := normalizeNodePanelInput(&req, s.netsecOptions()); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	panel := &models.NodePanel{
		PanelType:       req.PanelType,
		BaseURL:         req.BaseURL,
		BasePath:        req.BasePath,
		PublicHost:      req.PublicHost,
		AuthMode:        req.AuthMode,
		TLSMode:         req.TLSMode,
		PinnedSHA256:    req.PinnedSHA256,
		PermissionLevel: req.PermissionLevel,
		APIGeneration:   req.APIGeneration,
	}
	creds := models.NodePanelCredentials{
		Token:      strings.TrimSpace(req.Token),
		Username:   strings.TrimSpace(req.Username),
		Password:   req.Password,
		TOTPSecret: strings.TrimSpace(req.TOTPSecret),
	}
	snap := panelpoller.ProbePanel(r.Context(), panel, creds)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       snap.Status == models.PanelStatusOnline,
		"snapshot": snap,
	})
}

func (s *Server) handleTestNodePanelByID(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid node panel id")
		return
	}
	panel, err := s.store.GetNodePanelByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node panel not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load node panel")
		return
	}
	creds, err := s.store.DecryptPanelCredentials(panel.CredentialsEnc)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to decrypt panel credentials")
		return
	}
	snap := panelpoller.ProbePanel(r.Context(), panel, creds)
	genToPersist := ""
	if panel.APIGeneration == models.APIGenAuto && (snap.APIGeneration == models.APIGenV3Modern || snap.APIGeneration == models.APIGenV2Legacy) {
		genToPersist = snap.APIGeneration
	}
	_ = s.store.UpdateNodePanelTelemetry(
		r.Context(),
		panel.ID,
		snap.Status,
		snap.DetectedVersion,
		genToPersist,
		snap.CPUUsage,
		snap.RAMUsage,
		snap.OnlineClients,
		snap.InboundCount,
		snap.LastError,
	)
	updated, _ := s.store.GetNodePanelByID(r.Context(), id)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       snap.Status == models.PanelStatusOnline,
		"snapshot": snap,
		"panel":    updated,
	})
}

func (s *Server) loadPanelAndCreds(w http.ResponseWriter, r *http.Request) (*models.NodePanel, models.NodePanelCredentials, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid node panel id")
		return nil, models.NodePanelCredentials{}, false
	}
	panel, err := s.store.GetNodePanelByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node panel not found")
			return nil, models.NodePanelCredentials{}, false
		}
		writeError(w, http.StatusInternalServerError, "failed to load node panel")
		return nil, models.NodePanelCredentials{}, false
	}
	creds, err := s.store.DecryptPanelCredentials(panel.CredentialsEnc)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to decrypt panel credentials")
		return nil, models.NodePanelCredentials{}, false
	}
	return panel, creds, true
}

func (s *Server) newMixGateClient(panel *models.NodePanel, creds models.NodePanelCredentials) (*mixgatefed.Client, error) {
	return mixgatefed.NewClient(mixgatefed.Config{
		BaseURL:              panel.BaseURL,
		BasePath:             panel.BasePath,
		FederationKey:        creds.Token,
		TLSMode:              panel.TLSMode,
		PinnedSHA256:         panel.PinnedSHA256,
		AllowLoopbackForTest: s.allowLoopbackForTest,
	})
}

func (s *Server) new3xUIClient(panel *models.NodePanel, creds models.NodePanelCredentials) (*threexui.Client, error) {
	return threexui.NewClient(threexui.Config{
		BaseURL:              panel.BaseURL,
		BasePath:             panel.BasePath,
		PublicHost:           panel.PublicHost,
		AuthMode:             panel.AuthMode,
		BearerToken:          creds.Token,
		Username:             creds.Username,
		Password:             creds.Password,
		TOTPSecret:           creds.TOTPSecret,
		TLSMode:              panel.TLSMode,
		PinnedSHA256:         panel.PinnedSHA256,
		APIGeneration:        panel.APIGeneration,
		AllowLoopbackForTest: s.allowLoopbackForTest,
	})
}

func (s *Server) handleNodePanelListInbounds(w http.ResponseWriter, r *http.Request) {
	panel, creds, ok := s.loadPanelAndCreds(w, r)
	if !ok {
		return
	}

	if panel.PanelType == models.PanelTypeMixGate {
		client, err := s.newMixGateClient(panel, creds)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		list, err := client.ListInbounds(r.Context())
		if err != nil {
			writeRemoteErr(w, err)
			return
		}
		out := make([]unifiedRemoteInbound, 0, len(list))
		for _, inb := range list {
			out = append(out, unifiedRemoteInbound{
				ID:          strconv.FormatInt(inb.ID, 10),
				NodeName:    inb.NodeName,
				Tag:         inb.Tag,
				Remark:      inb.Tag,
				Protocol:    inb.Protocol,
				Port:        inb.ListenPort,
				ClientCount: int(inb.ClientCount),
				Enabled:     inb.Enabled,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"inbounds": out})
		return
	}

	client, err := s.new3xUIClient(panel, creds)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	list, err := client.ListInbounds(r.Context())
	if err != nil {
		writeRemoteErr(w, err)
		return
	}
	out := make([]unifiedRemoteInbound, 0, len(list))
	for _, inb := range list {
		clients := threexui.ParseInboundClients(inb.Settings)
		count := len(clients)
		if count == 0 {
			count = len(inb.ClientStats)
		}
		remark := inb.Remark
		if remark == "" {
			remark = inb.Tag
		}
		out = append(out, unifiedRemoteInbound{
			ID:          strconv.FormatInt(inb.ID, 10),
			Tag:         inb.Tag,
			Remark:      remark,
			Protocol:    inb.Protocol,
			Port:        inb.Port,
			ClientCount: count,
			Enabled:     inb.Enable,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"inbounds": out})
}

func (s *Server) handleNodePanelCreateInbound(w http.ResponseWriter, r *http.Request) {
	panel, creds, ok := s.loadPanelAndCreds(w, r)
	if !ok {
		return
	}
	if panel.PermissionLevel != models.PermFullControl {
		writeError(w, http.StatusForbidden, "node panel permission_level must be full_control to create remote inbounds")
		return
	}

	var req struct {
		NodeID         int64           `json:"node_id"`
		Tag            string          `json:"tag"`
		Remark         string          `json:"remark"`
		Protocol       string          `json:"protocol"`
		ListenPort     int             `json:"listen_port"`
		Port           int             `json:"port"`
		Settings       json.RawMessage `json:"settings"`
		StreamSettings string          `json:"stream_settings"`
		Enabled        *bool           `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid inbound payload")
		return
	}

	port := req.ListenPort
	if port == 0 {
		port = req.Port
	}

	if panel.PanelType == models.PanelTypeMixGate {
		client, err := s.newMixGateClient(panel, creds)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		tag := strings.TrimSpace(req.Tag)
		if tag == "" {
			tag = strings.TrimSpace(req.Remark)
		}
		created, err := client.CreateInbound(r.Context(), mixgatefed.CreateInboundRequest{
			NodeID:     req.NodeID,
			Tag:        tag,
			Protocol:   req.Protocol,
			ListenPort: port,
			Settings:   req.Settings,
			Enabled:    req.Enabled,
		})
		if err != nil {
			writeRemoteErr(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"inbound": created})
		return
	}

	client, err := s.new3xUIClient(panel, creds)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	settingsStr := `{"clients":[],"decryption":"none"}`
	if len(req.Settings) > 0 {
		settingsStr = string(req.Settings)
	}
	streamStr := req.StreamSettings
	if strings.TrimSpace(streamStr) == "" {
		streamStr = `{"network":"tcp","security":"none"}`
	}
	remark := strings.TrimSpace(req.Remark)
	if remark == "" {
		remark = strings.TrimSpace(req.Tag)
	}
	created, err := client.AddInbound(r.Context(), threexui.AddInboundRequest{
		Remark:         remark,
		Enable:         enabled,
		Port:           port,
		Protocol:       req.Protocol,
		Settings:       settingsStr,
		StreamSettings: streamStr,
		Sniffing:       `{"enabled":true,"destOverride":["http","tls","quic"]}`,
	})
	if err != nil {
		writeRemoteErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"inbound": created})
}

func (s *Server) handleNodePanelListClients(w http.ResponseWriter, r *http.Request) {
	panel, creds, ok := s.loadPanelAndCreds(w, r)
	if !ok {
		return
	}

	if panel.PanelType == models.PanelTypeMixGate {
		client, err := s.newMixGateClient(panel, creds)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		list, err := client.ListClients(r.Context())
		if err != nil {
			writeRemoteErr(w, err)
			return
		}
		out := make([]unifiedRemoteClient, 0, len(list))
		for _, c := range list {
			var expMs int64
			if c.ExpiryTime != nil && *c.ExpiryTime != "" {
				if parsed, pErr := time.Parse(time.RFC3339, *c.ExpiryTime); pErr == nil {
					expMs = parsed.UnixMilli()
				}
			}
			idStr := strconv.FormatInt(c.ID, 10)
			out = append(out, unifiedRemoteClient{
				ID:                idStr,
				ClientKey:         idStr,
				InboundID:         strconv.FormatInt(c.InboundID, 10),
				InboundTag:        c.InboundTag,
				Protocol:          c.InboundProtocol,
				Email:             c.EmailOrName,
				TrafficLimitBytes: c.TrafficLimitBytes,
				TrafficUsedBytes:  c.TrafficUsedBytes,
				ExpiryTimeMs:      expMs,
				Online:            c.Online,
				Enabled:           c.Enabled,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"clients": out})
		return
	}

	client, err := s.new3xUIClient(panel, creds)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	inbounds, err := client.ListInbounds(r.Context())
	if err != nil {
		writeRemoteErr(w, err)
		return
	}
	onlineSet := make(map[string]bool)
	if onlines, onErr := client.GetOnlineClients(r.Context()); onErr == nil {
		for _, em := range onlines {
			onlineSet[strings.ToLower(em)] = true
		}
	}

	out := make([]unifiedRemoteClient, 0)
	for _, inb := range inbounds {
		statsByEmail := make(map[string]threexui.ClientTraffic, len(inb.ClientStats))
		for _, st := range inb.ClientStats {
			statsByEmail[strings.ToLower(st.Email)] = st
		}
		specs := threexui.ParseInboundClients(inb.Settings)
		remark := inb.Remark
		if remark == "" {
			remark = inb.Tag
		}
		for _, sp := range specs {
			key := threexui.ClientKeyForSpec(inb.Protocol, sp)
			st := statsByEmail[strings.ToLower(sp.Email)]
			used := st.Up + st.Down
			limit := sp.TotalGB
			if limit == 0 && st.Total > 0 {
				limit = st.Total
			}
			out = append(out, unifiedRemoteClient{
				ID:                key,
				ClientKey:         key,
				InboundID:         strconv.FormatInt(inb.ID, 10),
				InboundTag:        remark,
				Protocol:          inb.Protocol,
				Email:             sp.Email,
				TrafficLimitBytes: limit,
				TrafficUsedBytes:  used,
				ExpiryTimeMs:      sp.ExpiryTime,
				Online:            onlineSet[strings.ToLower(sp.Email)],
				Enabled:           sp.Enable,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": out})
}

func (s *Server) handleNodePanelCreateClient(w http.ResponseWriter, r *http.Request) {
	panel, creds, ok := s.loadPanelAndCreds(w, r)
	if !ok {
		return
	}
	if panel.PermissionLevel == models.PermReadOnly {
		writeError(w, http.StatusForbidden, "node panel is read_only")
		return
	}

	var req struct {
		InboundID            string `json:"inbound_id"`
		Email                string `json:"email"`
		TrafficLimitBytes    int64  `json:"traffic_limit_bytes"`
		ExpiryTime           string `json:"expiry_time"`
		ExpiryTimeMs         int64  `json:"expiry_time_ms"`
		LimitIP              int    `json:"limit_ip"`
		Flow                 string `json:"flow"`
		Enabled              *bool  `json:"enabled"`
		LinkToLocalClientID  int64  `json:"link_to_local_client_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid remote client payload")
		return
	}
	req.Email = strings.TrimSpace(req.Email)
	if req.InboundID == "" || req.Email == "" {
		writeError(w, http.StatusBadRequest, "inbound_id and email are required")
		return
	}
	inboundID, err := strconv.ParseInt(strings.TrimSpace(req.InboundID), 10, 64)
	if err != nil || inboundID <= 0 {
		writeError(w, http.StatusBadRequest, "invalid inbound_id")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	if panel.PanelType == models.PanelTypeMixGate {
		client, err := s.newMixGateClient(panel, creds)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		expiryStr := strings.TrimSpace(req.ExpiryTime)
		if expiryStr == "" && req.ExpiryTimeMs > 0 {
			expiryStr = time.UnixMilli(req.ExpiryTimeMs).UTC().Format(time.RFC3339)
		}
		created, err := client.CreateClient(r.Context(), mixgatefed.CreateClientRequest{
			InboundID:         inboundID,
			EmailOrName:       req.Email,
			TrafficLimitBytes: req.TrafficLimitBytes,
			ExpiryTime:        expiryStr,
			MaxDevices:        req.LimitIP,
			Enabled:           &enabled,
		})
		if err != nil {
			writeRemoteErr(w, err)
			return
		}
		var links []string
		if exp, expErr := client.ExportClient(r.Context(), created.ID); expErr == nil && exp != nil {
			if exp.PrimaryURI != "" {
				links = append(links, exp.PrimaryURI)
			}
			for _, cfg := range exp.Configs {
				if cfg.ShareURI != "" && cfg.ShareURI != exp.PrimaryURI {
					links = append(links, cfg.ShareURI)
				}
			}
		}
		if req.LinkToLocalClientID > 0 {
			_, _ = s.store.CreateRemoteClientBinding(r.Context(), &models.RemoteClientBinding{
				ClientID:        req.LinkToLocalClientID,
				NodePanelID:     panel.ID,
				RemoteInboundID: req.InboundID,
				RemoteClientID:  strconv.FormatInt(created.ID, 10),
				RemoteEmail:     created.EmailOrName,
				ShareLinks:      links,
				Enabled:         enabled,
			})
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"client":      created,
			"share_links": links,
		})
		return
	}

	client, err := s.new3xUIClient(panel, creds)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	inb, err := client.GetInbound(r.Context(), inboundID)
	if err != nil {
		writeRemoteErr(w, err)
		return
	}

	expiryMs := req.ExpiryTimeMs
	if expiryMs == 0 && strings.TrimSpace(req.ExpiryTime) != "" {
		if parsed, pErr := time.Parse(time.RFC3339, strings.TrimSpace(req.ExpiryTime)); pErr == nil {
			expiryMs = parsed.UnixMilli()
		}
	}

	clientUUID := uuid.NewString()
	subID, _ := crypto.RandomTokenHex(8)
	spec := threexui.ClientSpec{
		ID:         clientUUID,
		UUID:       clientUUID,
		Email:      req.Email,
		Flow:       strings.TrimSpace(req.Flow),
		TotalGB:    req.TrafficLimitBytes,
		ExpiryTime: expiryMs,
		LimitIP:    req.LimitIP,
		Enable:     enabled,
		SubID:      subID,
		TgID:       "",
	}
	proto := strings.ToLower(strings.TrimSpace(inb.Protocol))
	if proto == "trojan" || proto == "shadowsocks" {
		pwd, _ := crypto.RandomPassword(18)
		spec.Password = pwd
	}

	if err := client.AddClient(r.Context(), inboundID, spec); err != nil {
		writeRemoteErr(w, err)
		return
	}

	refreshedInb, _ := client.GetInbound(r.Context(), inboundID)
	links, _ := client.GetClientShareLinks(r.Context(), req.Email, refreshedInb)
	remoteClientKey := threexui.ClientKeyForSpec(inb.Protocol, spec)

	if req.LinkToLocalClientID > 0 {
		_, _ = s.store.CreateRemoteClientBinding(r.Context(), &models.RemoteClientBinding{
			ClientID:        req.LinkToLocalClientID,
			NodePanelID:     panel.ID,
			RemoteInboundID: req.InboundID,
			RemoteClientID:  remoteClientKey,
			RemoteEmail:     req.Email,
			ShareLinks:      links,
			Enabled:         enabled,
		})
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"client": unifiedRemoteClient{
			ID:                remoteClientKey,
			ClientKey:         remoteClientKey,
			InboundID:         req.InboundID,
			InboundTag:        inb.Remark,
			Protocol:          inb.Protocol,
			Email:             req.Email,
			TrafficLimitBytes: req.TrafficLimitBytes,
			ExpiryTimeMs:      expiryMs,
			Enabled:           enabled,
		},
		"share_links": links,
	})
}

func (s *Server) handleNodePanelToggleClient(w http.ResponseWriter, r *http.Request) {
	panel, creds, ok := s.loadPanelAndCreds(w, r)
	if !ok {
		return
	}
	if panel.PermissionLevel == models.PermReadOnly {
		writeError(w, http.StatusForbidden, "node panel is read_only")
		return
	}
	clientKey := strings.TrimSpace(r.PathValue("clientKey"))
	if clientKey == "" {
		writeError(w, http.StatusBadRequest, "clientKey is required")
		return
	}

	if panel.PanelType == models.PanelTypeMixGate {
		cid, err := strconv.ParseInt(clientKey, 10, 64)
		if err != nil || cid <= 0 {
			writeError(w, http.StatusBadRequest, "invalid remote client id")
			return
		}
		client, err := s.newMixGateClient(panel, creds)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		enabled, err := client.ToggleClient(r.Context(), cid)
		if err != nil {
			writeRemoteErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"enabled": enabled})
		return
	}

	inboundID, _ := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("inbound_id")), 10, 64)
	client, err := s.new3xUIClient(panel, creds)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	inb, spec, found := find3xUIClient(r, client, inboundID, clientKey)
	if !found {
		writeError(w, http.StatusNotFound, "remote 3x-ui client not found")
		return
	}
	spec.Enable = !spec.Enable
	if err := client.UpdateClient(r.Context(), inb.ID, threexui.ClientKeyForSpec(inb.Protocol, spec), spec); err != nil {
		writeRemoteErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": spec.Enable})
}

func (s *Server) handleNodePanelResetClientTraffic(w http.ResponseWriter, r *http.Request) {
	panel, creds, ok := s.loadPanelAndCreds(w, r)
	if !ok {
		return
	}
	if panel.PermissionLevel == models.PermReadOnly {
		writeError(w, http.StatusForbidden, "node panel is read_only")
		return
	}
	clientKey := strings.TrimSpace(r.PathValue("clientKey"))
	if clientKey == "" {
		writeError(w, http.StatusBadRequest, "clientKey is required")
		return
	}

	if panel.PanelType == models.PanelTypeMixGate {
		cid, err := strconv.ParseInt(clientKey, 10, 64)
		if err != nil || cid <= 0 {
			writeError(w, http.StatusBadRequest, "invalid remote client id")
			return
		}
		client, err := s.newMixGateClient(panel, creds)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := client.ResetClientTraffic(r.Context(), cid); err != nil {
			writeRemoteErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "reset"})
		return
	}

	inboundID, _ := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("inbound_id")), 10, 64)
	email := strings.TrimSpace(r.URL.Query().Get("email"))
	client, err := s.new3xUIClient(panel, creds)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if inboundID <= 0 || email == "" {
		inb, spec, found := find3xUIClient(r, client, inboundID, clientKey)
		if !found {
			writeError(w, http.StatusNotFound, "remote 3x-ui client not found")
			return
		}
		inboundID = inb.ID
		email = spec.Email
	}
	if err := client.ResetClientTraffic(r.Context(), inboundID, email); err != nil {
		writeRemoteErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "reset"})
}

func (s *Server) handleNodePanelDeleteClient(w http.ResponseWriter, r *http.Request) {
	panel, creds, ok := s.loadPanelAndCreds(w, r)
	if !ok {
		return
	}
	if panel.PermissionLevel == models.PermReadOnly {
		writeError(w, http.StatusForbidden, "node panel is read_only")
		return
	}
	clientKey := strings.TrimSpace(r.PathValue("clientKey"))
	if clientKey == "" {
		writeError(w, http.StatusBadRequest, "clientKey is required")
		return
	}

	if panel.PanelType == models.PanelTypeMixGate {
		cid, err := strconv.ParseInt(clientKey, 10, 64)
		if err != nil || cid <= 0 {
			writeError(w, http.StatusBadRequest, "invalid remote client id")
			return
		}
		client, err := s.newMixGateClient(panel, creds)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := client.DeleteClient(r.Context(), cid); err != nil {
			writeRemoteErr(w, err)
			return
		}
		_ = s.store.DeleteRemoteClientBindingByRemote(r.Context(), panel.ID, clientKey)
		writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
		return
	}

	inboundID, _ := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("inbound_id")), 10, 64)
	client, err := s.new3xUIClient(panel, creds)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	keyToDelete := clientKey
	if inboundID <= 0 {
		inb, spec, found := find3xUIClient(r, client, 0, clientKey)
		if !found {
			writeError(w, http.StatusNotFound, "remote 3x-ui client not found")
			return
		}
		inboundID = inb.ID
		keyToDelete = threexui.ClientKeyForSpec(inb.Protocol, spec)
	}
	if err := client.DeleteClient(r.Context(), inboundID, keyToDelete); err != nil {
		writeRemoteErr(w, err)
		return
	}
	_ = s.store.DeleteRemoteClientBindingByRemote(r.Context(), panel.ID, keyToDelete)
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

func (s *Server) handleNodePanelExportClient(w http.ResponseWriter, r *http.Request) {
	panel, creds, ok := s.loadPanelAndCreds(w, r)
	if !ok {
		return
	}
	clientKey := strings.TrimSpace(r.PathValue("clientKey"))
	if clientKey == "" {
		writeError(w, http.StatusBadRequest, "clientKey is required")
		return
	}

	if panel.PanelType == models.PanelTypeMixGate {
		cid, err := strconv.ParseInt(clientKey, 10, 64)
		if err != nil || cid <= 0 {
			writeError(w, http.StatusBadRequest, "invalid remote client id")
			return
		}
		client, err := s.newMixGateClient(panel, creds)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		exp, err := client.ExportClient(r.Context(), cid)
		if err != nil {
			writeRemoteErr(w, err)
			return
		}
		links := make([]string, 0)
		if exp.PrimaryURI != "" {
			links = append(links, exp.PrimaryURI)
		}
		for _, cfg := range exp.Configs {
			if cfg.ShareURI != "" && cfg.ShareURI != exp.PrimaryURI {
				links = append(links, cfg.ShareURI)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"share_links": links,
			"primary_uri": exp.PrimaryURI,
			"qr_payload":  exp.QRPayload,
			"configs":     exp.Configs,
		})
		return
	}

	inboundID, _ := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("inbound_id")), 10, 64)
	email := strings.TrimSpace(r.URL.Query().Get("email"))
	client, err := s.new3xUIClient(panel, creds)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var inbHint *threexui.Inbound
	if inboundID > 0 {
		if inb, inbErr := client.GetInbound(r.Context(), inboundID); inbErr == nil {
			inbHint = inb
		}
	}
	if email == "" {
		if inb, spec, found := find3xUIClient(r, client, inboundID, clientKey); found {
			inbHint = inb
			email = spec.Email
		} else {
			email = clientKey
		}
	}
	links, err := client.GetClientShareLinks(r.Context(), email, inbHint)
	if err != nil {
		writeRemoteErr(w, err)
		return
	}
	primary := ""
	if len(links) > 0 {
		primary = links[0]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"share_links": links,
		"primary_uri": primary,
		"qr_payload":  primary,
	})
}

func find3xUIClient(r *http.Request, client *threexui.Client, inboundID int64, clientKey string) (*threexui.Inbound, threexui.ClientSpec, bool) {
	if inboundID > 0 {
		if inb, err := client.GetInbound(r.Context(), inboundID); err == nil {
			for _, sp := range threexui.ParseInboundClients(inb.Settings) {
				if sp.ID == clientKey || sp.UUID == clientKey || sp.Password == clientKey || strings.EqualFold(sp.Email, clientKey) {
					return inb, sp, true
				}
			}
		}
	}
	inbounds, err := client.ListInbounds(r.Context())
	if err != nil {
		return nil, threexui.ClientSpec{}, false
	}
	for i := range inbounds {
		for _, sp := range threexui.ParseInboundClients(inbounds[i].Settings) {
			if sp.ID == clientKey || sp.UUID == clientKey || sp.Password == clientKey || strings.EqualFold(sp.Email, clientKey) {
				return &inbounds[i], sp, true
			}
		}
	}
	return nil, threexui.ClientSpec{}, false
}

func writeRemoteErr(w http.ResponseWriter, err error) {
	var fedErr *mixgatefed.APIError
	if errors.As(err, &fedErr) {
		writeError(w, fedErr.StatusCode, fedErr.Message)
		return
	}
	var xuiErr *threexui.APIError
	if errors.As(err, &xuiErr) {
		writeError(w, xuiErr.StatusCode, xuiErr.Message)
		return
	}
	writeError(w, http.StatusBadGateway, fmt.Sprintf("remote panel error: %v", err))
}
