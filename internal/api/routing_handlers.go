package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"mixgate/internal/database"
	"mixgate/internal/middleware"
	"mixgate/internal/models"
)

type routingRulePayload struct {
	NodeID          flexInt64  `json:"node_id"`
	InboundID       flexInt64  `json:"inbound_id"`
	OutboundID      *flexInt64 `json:"outbound_id"`
	UseWARP         *bool      `json:"use_warp"`
	WARPOutboundID  *flexInt64 `json:"warp_outbound_id"`
	WARPMode        string     `json:"warp_mode"`
	WARPDomains     []string   `json:"warp_domains"`
	IPBlacklist     []string   `json:"ip_blacklist"`
	IPWhitelist     []string   `json:"ip_whitelist"`
	WhitelistMode   string     `json:"whitelist_mode"`
	BlockPrivateIPs *bool      `json:"block_private_ips"`
	Enabled         *bool      `json:"enabled"`
}

func (s *Server) handleListRoutingRules(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var nodeID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("node_id")); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil && parsed > 0 {
			nodeID = parsed
		}
	}
	var inboundID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("inbound_id")); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil && parsed > 0 {
			inboundID = parsed
		}
	}

	rules, err := s.store.ListRoutingRules(r.Context(), nodeID, inboundID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load routing rules")
		return
	}
	if admin.Role != models.RoleSuperAdmin {
		rules = filterRoutingRulesForReseller(admin, rules)
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) handleCreateRoutingRule(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var req routingRulePayload
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid routing rule payload")
		return
	}

	rule, statusCode, errMsg := s.validateRoutingRulePayload(r, admin, nil, req)
	if errMsg != "" {
		writeError(w, statusCode, errMsg)
		return
	}

	saved, err := s.store.UpsertRoutingRule(r.Context(), rule)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save routing rule")
		return
	}

	s.pushNodeSync(r.Context(), saved.NodeID)
	writeJSON(w, http.StatusCreated, map[string]any{"rule": saved})
}

func (s *Server) handleUpdateRoutingRule(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid routing rule id")
		return
	}

	existing, err := s.store.GetRoutingRuleByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "routing rule not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load routing rule")
		return
	}

	if admin.Role != models.RoleSuperAdmin && !resellerCanAccessNode(admin, existing.NodeID) {
		writeError(w, http.StatusForbidden, "permission denied for target node")
		return
	}

	var req routingRulePayload
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid routing rule payload")
		return
	}

	rule, statusCode, errMsg := s.validateRoutingRulePayload(r, admin, existing, req)
	if errMsg != "" {
		writeError(w, statusCode, errMsg)
		return
	}
	rule.ID = existing.ID

	updated, err := s.store.UpdateRoutingRule(r.Context(), rule)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, "a routing rule already exists for this inbound")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update routing rule")
		return
	}

	s.pushNodeSync(r.Context(), updated.NodeID)
	if existing.NodeID != updated.NodeID {
		s.pushNodeSync(r.Context(), existing.NodeID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"rule": updated})
}

func (s *Server) handleDeleteRoutingRule(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid routing rule id")
		return
	}

	existing, err := s.store.GetRoutingRuleByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "routing rule not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load routing rule")
		return
	}

	if admin.Role != models.RoleSuperAdmin && !resellerCanAccessNode(admin, existing.NodeID) {
		writeError(w, http.StatusForbidden, "permission denied for target node")
		return
	}

	if err := s.store.DeleteRoutingRule(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete routing rule")
		return
	}

	s.pushNodeSync(r.Context(), existing.NodeID)
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

func (s *Server) validateRoutingRulePayload(
	r *http.Request,
	admin *models.Admin,
	existing *models.RoutingRule,
	req routingRulePayload,
) (*models.RoutingRule, int, string) {
	inboundID := int64(req.InboundID)
	if inboundID <= 0 && existing != nil {
		inboundID = existing.InboundID
	}
	if inboundID <= 0 {
		return nil, http.StatusBadRequest, "inbound_id is required"
	}

	inb, err := s.store.GetInboundByID(r.Context(), inboundID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return nil, http.StatusNotFound, "target inbound not found"
		}
		return nil, http.StatusInternalServerError, "failed to verify target inbound"
	}

	if int64(req.NodeID) > 0 && int64(req.NodeID) != inb.NodeID {
		return nil, http.StatusBadRequest, "inbound_id does not belong to the specified node_id"
	}
	nodeID := inb.NodeID
	node, err := s.store.GetNodeByID(r.Context(), nodeID)
	if err != nil {
		return nil, http.StatusNotFound, "target node not found"
	}
	if node.NodeRole == models.NodeRoleMixel {
		return nil, http.StatusBadRequest, "iran tunnel relay (mixel) servers cannot host routing rules"
	}

	if admin.Role != models.RoleSuperAdmin && !resellerCanAccessNode(admin, nodeID) {
		return nil, http.StatusForbidden, "permission denied for target node"
	}

	var outboundID *int64
	if req.OutboundID != nil {
		v := int64(*req.OutboundID)
		if v > 0 {
			outboundID = &v
		}
	} else if existing != nil {
		outboundID = existing.OutboundID
	}

	if outboundID != nil {
		ob, err := s.store.GetOutboundByID(r.Context(), *outboundID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				return nil, http.StatusNotFound, "target outbound not found"
			}
			return nil, http.StatusInternalServerError, "failed to verify target outbound"
		}
		if ob.NodeID != nodeID {
			return nil, http.StatusBadRequest, "outbound_id must belong to the same node_id as inbound_id"
		}
	}

	useWARP := false
	if existing != nil {
		useWARP = existing.UseWARP
	}
	if req.UseWARP != nil {
		useWARP = *req.UseWARP
	}

	var warpOutboundID *int64
	if req.WARPOutboundID != nil {
		v := int64(*req.WARPOutboundID)
		if v > 0 {
			warpOutboundID = &v
		}
	} else if existing != nil {
		warpOutboundID = existing.WARPOutboundID
	}

	if warpOutboundID != nil {
		wob, err := s.store.GetOutboundByID(r.Context(), *warpOutboundID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				return nil, http.StatusNotFound, "target warp outbound not found"
			}
			return nil, http.StatusInternalServerError, "failed to verify warp outbound"
		}
		if wob.NodeID != nodeID {
			return nil, http.StatusBadRequest, "warp_outbound_id must belong to the same node_id as inbound_id"
		}
	}

	warpMode := strings.ToLower(strings.TrimSpace(req.WARPMode))
	if warpMode == "" {
		if existing != nil && existing.WARPMode != "" {
			warpMode = existing.WARPMode
		} else {
			warpMode = "all"
		}
	}
	if warpMode != "all" && warpMode != "domains_only" {
		return nil, http.StatusBadRequest, "warp_mode must be all or domains_only"
	}

	wlMode := strings.ToLower(strings.TrimSpace(req.WhitelistMode))
	if wlMode == "" {
		if existing != nil && existing.WhitelistMode != "" {
			wlMode = existing.WhitelistMode
		} else {
			wlMode = "direct_bypass"
		}
	}
	if wlMode != "direct_bypass" && wlMode != "strict_allow_only" {
		return nil, http.StatusBadRequest, "whitelist_mode must be direct_bypass or strict_allow_only"
	}

	warpDomains := req.WARPDomains
	if warpDomains == nil && existing != nil {
		warpDomains = existing.WARPDomains
	}
	warpDomains = cleanStringList(warpDomains)

	ipBlacklist := req.IPBlacklist
	if ipBlacklist == nil && existing != nil {
		ipBlacklist = existing.IPBlacklist
	}
	ipBlacklist = cleanStringList(ipBlacklist)
	for _, entry := range ipBlacklist {
		if err := validateIPOrCIDR(entry); err != nil {
			return nil, http.StatusBadRequest, fmt.Sprintf("ip_blacklist entry %q is invalid: %s", entry, err.Error())
		}
	}

	ipWhitelist := req.IPWhitelist
	if ipWhitelist == nil && existing != nil {
		ipWhitelist = existing.IPWhitelist
	}
	ipWhitelist = cleanStringList(ipWhitelist)
	for _, entry := range ipWhitelist {
		if err := validateIPOrCIDR(entry); err != nil {
			return nil, http.StatusBadRequest, fmt.Sprintf("ip_whitelist entry %q is invalid: %s", entry, err.Error())
		}
	}

	blockPrivate := true
	if existing != nil {
		blockPrivate = existing.BlockPrivateIPs
	}
	if req.BlockPrivateIPs != nil {
		blockPrivate = *req.BlockPrivateIPs
	}

	enabled := true
	if existing != nil {
		enabled = existing.Enabled
	}
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	return &models.RoutingRule{
		NodeID:          nodeID,
		InboundID:       inboundID,
		OutboundID:      outboundID,
		UseWARP:         useWARP,
		WARPOutboundID:  warpOutboundID,
		WARPMode:        warpMode,
		WARPDomains:     warpDomains,
		IPBlacklist:     ipBlacklist,
		IPWhitelist:     ipWhitelist,
		WhitelistMode:   wlMode,
		BlockPrivateIPs: blockPrivate,
		Enabled:         enabled,
	}, 0, ""
}

func filterRoutingRulesForReseller(admin *models.Admin, rules []models.RoutingRule) []models.RoutingRule {
	out := make([]models.RoutingRule, 0, len(rules))
	for _, r := range rules {
		if resellerCanAccessNode(admin, r.NodeID) {
			out = append(out, r)
		}
	}
	return out
}
