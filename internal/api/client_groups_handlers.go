package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"mixgate/internal/database"
	"mixgate/internal/middleware"
	"mixgate/internal/models"
)

type flexibleInt64List []int64

func (f *flexibleInt64List) UnmarshalJSON(data []byte) error {
	var rawList []any
	if err := json.Unmarshal(data, &rawList); err != nil {
		return err
	}
	out := make([]int64, 0, len(rawList))
	seen := make(map[int64]bool, len(rawList))
	for _, item := range rawList {
		var v int64
		switch t := item.(type) {
		case float64:
			v = int64(t)
		case string:
			parsed, err := strconv.ParseInt(strings.TrimSpace(t), 10, 64)
			if err != nil {
				return fmt.Errorf("invalid id %q", t)
			}
			v = parsed
		default:
			return errors.New("invalid id type")
		}
		if v > 0 && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	*f = out
	return nil
}

type clientGroupRequest struct {
	Name              string            `json:"name"`
	Color             string            `json:"color"`
	Description       string            `json:"description"`
	DefaultInboundIDs flexibleInt64List `json:"default_inbound_ids"`
}

func (s *Server) handleListClientGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := s.store.ListClientGroups(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list client groups")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": groups})
}

func (s *Server) handleCreateClientGroup(w http.ResponseWriter, r *http.Request) {
	var req clientGroupRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid client group payload")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 64 {
		writeError(w, http.StatusBadRequest, "group name is required (max 64 chars)")
		return
	}
	color := strings.TrimSpace(req.Color)
	if color == "" {
		color = "#10b981"
	}
	id, err := s.store.CreateClientGroup(r.Context(), &models.ClientGroup{
		Name:              req.Name,
		Color:             color,
		Description:       strings.TrimSpace(req.Description),
		DefaultInboundIDs: []int64(req.DefaultInboundIDs),
	})
	if err != nil {
		writeError(w, http.StatusConflict, "failed to create client group: "+err.Error())
		return
	}
	created, err := s.store.GetClientGroupByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load created group")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"group": created})
}

func (s *Server) handleUpdateClientGroup(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid group id")
		return
	}
	existing, err := s.store.GetClientGroupByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "group not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load group")
		return
	}
	var req clientGroupRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid client group payload")
		return
	}
	if strings.TrimSpace(req.Name) != "" {
		existing.Name = strings.TrimSpace(req.Name)
	}
	if strings.TrimSpace(req.Color) != "" {
		existing.Color = strings.TrimSpace(req.Color)
	}
	existing.Description = strings.TrimSpace(req.Description)
	if req.DefaultInboundIDs != nil {
		existing.DefaultInboundIDs = []int64(req.DefaultInboundIDs)
	}
	if err := s.store.UpdateClientGroup(r.Context(), existing); err != nil {
		writeError(w, http.StatusConflict, "failed to update group: "+err.Error())
		return
	}
	updated, err := s.store.GetClientGroupByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reload group")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"group": updated})
}

func (s *Server) handleDeleteClientGroup(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid group id")
		return
	}
	if err := s.store.DeleteClientGroup(r.Context(), id); err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "group not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete group")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

type bulkClientActionRequest struct {
	Action        string            `json:"action"`
	ClientIDs     flexibleInt64List `json:"client_ids"`
	GroupID       int64             `json:"group_id"`
	InboundIDs    flexibleInt64List `json:"inbound_ids"`
	Days          int               `json:"days"`
	TrafficGB     float64           `json:"traffic_gb"`
	TrafficBytes  int64             `json:"traffic_bytes"`
	TargetGroupID *int64            `json:"target_group_id"`
}

func (s *Server) handleBulkClientAction(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var req bulkClientActionRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid bulk action payload")
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		writeError(w, http.StatusBadRequest, "action is required")
		return
	}
	if action == "delete" {
		if admin.Role != models.RoleSuperAdmin && !admin.Permissions.CanDeleteClient {
			writeError(w, http.StatusForbidden, "permission denied: cannot delete clients")
			return
		}
	} else {
		if admin.Role != models.RoleSuperAdmin && !admin.Permissions.CanEditClient {
			writeError(w, http.StatusForbidden, "permission denied: cannot edit clients")
			return
		}
	}

	ctx := r.Context()
	targets := make([]models.Client, 0)
	if len(req.ClientIDs) > 0 {
		for _, cid := range req.ClientIDs {
			cl, err := s.store.GetClientByID(ctx, cid)
			if err != nil {
				continue
			}
			if admin.Role != models.RoleSuperAdmin && cl.AdminID != admin.ID {
				continue
			}
			targets = append(targets, *cl)
		}
	} else if req.GroupID > 0 {
		filter := database.ClientFilter{GroupID: req.GroupID}
		if admin.Role != models.RoleSuperAdmin {
			filter.AdminID = admin.ID
		}
		list, err := s.store.ListClients(ctx, filter)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load group clients")
			return
		}
		targets = list
	}

	if len(targets) == 0 {
		writeError(w, http.StatusBadRequest, "no matching clients selected")
		return
	}

	nodesToSync := make(map[int64]bool)
	affected := 0
	skipped := 0

	switch action {
	case "attach_inbounds":
		if len(req.InboundIDs) == 0 {
			writeError(w, http.StatusBadRequest, "inbound_ids required for attach_inbounds")
			return
		}
		inbs := make([]*models.Inbound, 0, len(req.InboundIDs))
		for _, inbID := range req.InboundIDs {
			inb, err := s.store.GetInboundByID(ctx, inbID)
			if err != nil {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("inbound %d not found", inbID))
				return
			}
			if admin.Role != models.RoleSuperAdmin {
				if err := s.checkResellerCanUseInbound(admin, inb); err != nil {
					writeError(w, http.StatusForbidden, err.Error())
					return
				}
			}
			inbs = append(inbs, inb)
		}
		for i := range targets {
			cl := &targets[i]
			existingSet := make(map[int64]bool)
			for _, ai := range cl.AttachedInbounds {
				existingSet[ai.InboundID] = true
			}
			changed := false
			for _, inb := range inbs {
				if existingSet[inb.ID] {
					continue
				}
				cfgJSON, err := s.generateConfigForInbound(ctx, inb, cl.EmailOrName, cl.MaxDevices)
				if err != nil {
					continue
				}
				if _, err := s.store.UpsertClientInbound(ctx, &models.ClientInbound{
					ClientID:   cl.ID,
					InboundID:  inb.ID,
					ConfigJSON: cfgJSON,
					Enabled:    cl.Enabled,
				}); err == nil {
					nodesToSync[inb.NodeID] = true
					changed = true
				}
			}
			if changed {
				affected++
			} else {
				skipped++
			}
		}

	case "detach_inbounds":
		if len(req.InboundIDs) == 0 {
			writeError(w, http.StatusBadRequest, "inbound_ids required for detach_inbounds")
			return
		}
		detachSet := make(map[int64]bool, len(req.InboundIDs))
		for _, id := range req.InboundIDs {
			detachSet[id] = true
		}
		for i := range targets {
			cl := &targets[i]
			remaining := make([]models.ClientInbound, 0)
			toRemove := make([]models.ClientInbound, 0)
			for _, ai := range cl.AttachedInbounds {
				if detachSet[ai.InboundID] {
					toRemove = append(toRemove, ai)
				} else {
					remaining = append(remaining, ai)
				}
			}
			if len(toRemove) == 0 || len(remaining) == 0 {
				skipped++
				continue
			}
			for _, rm := range toRemove {
				_ = s.store.DeleteClientInbound(ctx, cl.ID, rm.InboundID)
				nodesToSync[rm.NodeID] = true
			}
			if detachSet[cl.InboundID] {
				cl.InboundID = remaining[0].InboundID
				cl.ConfigJSON = remaining[0].ConfigJSON
				_ = s.store.UpdateClient(ctx, cl)
				nodesToSync[remaining[0].NodeID] = true
			}
			affected++
		}

	case "adjust_expiry":
		if req.Days == 0 {
			writeError(w, http.StatusBadRequest, "days must be non-zero")
			return
		}
		delta := time.Duration(req.Days) * 24 * time.Hour
		for i := range targets {
			cl := &targets[i]
			if cl.ExpiryTime == nil {
				if cl.OnHold && cl.FirstConnectedAt == nil && cl.OnHoldDurationSec > 0 {
					nextSec := cl.OnHoldDurationSec + int64(req.Days)*86400
					if nextSec < 86400 {
						nextSec = 86400
					}
					cl.OnHoldDurationSec = nextSec
					if err := s.store.UpdateClient(ctx, cl); err == nil {
						affected++
						s.collectClientNodes(ctx, cl.ID, nodesToSync)
					}
					continue
				}
				skipped++
				continue
			}
			next := cl.ExpiryTime.Add(delta)
			cl.ExpiryTime = &next
			if err := s.store.UpdateClient(ctx, cl); err == nil {
				affected++
				s.collectClientNodes(ctx, cl.ID, nodesToSync)
			}
		}

	case "adjust_traffic":
		addBytes := req.TrafficBytes
		if addBytes == 0 && req.TrafficGB != 0 {
			addBytes = int64(req.TrafficGB * 1024 * 1024 * 1024)
		}
		if addBytes == 0 {
			writeError(w, http.StatusBadRequest, "traffic_gb or traffic_bytes must be non-zero")
			return
		}
		for i := range targets {
			cl := &targets[i]
			if cl.TrafficLimitBytes == 0 && addBytes < 0 {
				skipped++
				continue
			}
			nextLimit := cl.TrafficLimitBytes + addBytes
			if nextLimit < 0 {
				nextLimit = 0
			}
			cl.TrafficLimitBytes = nextLimit
			if err := s.store.UpdateClient(ctx, cl); err == nil {
				affected++
				s.collectClientNodes(ctx, cl.ID, nodesToSync)
			}
		}

	case "set_group":
		var gid *int64
		if req.TargetGroupID != nil && *req.TargetGroupID > 0 {
			if _, err := s.store.GetClientGroupByID(ctx, *req.TargetGroupID); err != nil {
				writeError(w, http.StatusBadRequest, "target group not found")
				return
			}
			v := *req.TargetGroupID
			gid = &v
		}
		for i := range targets {
			cl := &targets[i]
			cl.GroupID = gid
			if err := s.store.UpdateClient(ctx, cl); err == nil {
				affected++
			}
		}

	case "enable", "disable":
		nextEnabled := action == "enable"
		if nextEnabled && admin.Role != models.RoleSuperAdmin {
			if err := checkResellerTrafficAndExpiry(admin); err != nil {
				writeError(w, http.StatusForbidden, err.Error())
				return
			}
		}
		for i := range targets {
			cl := &targets[i]
			if err := s.store.SetClientEnabled(ctx, cl.ID, nextEnabled); err == nil {
				affected++
				s.collectClientNodes(ctx, cl.ID, nodesToSync)
			}
		}

	case "reset_traffic":
		for i := range targets {
			cl := &targets[i]
			if err := s.store.ResetClientTraffic(ctx, cl.ID); err == nil {
				affected++
				s.collectClientNodes(ctx, cl.ID, nodesToSync)
			}
		}

	case "delete":
		for i := range targets {
			cl := &targets[i]
			s.collectClientNodes(ctx, cl.ID, nodesToSync)
			if err := s.store.SoftDeleteClient(ctx, cl.ID); err == nil {
				affected++
			}
		}

	default:
		writeError(w, http.StatusBadRequest, "unsupported bulk action: "+action)
		return
	}

	s.syncNodeSet(ctx, nodesToSync)
	writeJSON(w, http.StatusOK, map[string]any{
		"action":   action,
		"affected": affected,
		"skipped":  skipped,
	})
}

func (s *Server) collectClientNodes(ctx context.Context, clientID int64, dst map[int64]bool) {
	if ids, err := s.store.ListNodeIDsForClient(ctx, clientID); err == nil {
		for _, id := range ids {
			if id > 0 {
				dst[id] = true
			}
		}
	}
}

func (s *Server) syncNodeSet(ctx context.Context, nodes map[int64]bool) {
	if s.hub == nil {
		return
	}
	for nid := range nodes {
		if nid > 0 {
			_ = s.hub.PushSyncState(ctx, nid)
		}
	}
}

func (s *Server) checkResellerCanUseInbound(admin *models.Admin, inb *models.Inbound) error {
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

func (s *Server) generateConfigForInbound(ctx context.Context, inb *models.Inbound, emailOrName string, maxDevices int) (string, error) {
	existingJoin, _ := s.store.ListClientInboundsByInbound(ctx, inb.ID)
	existingClients := make([]models.Client, 0, len(existingJoin))
	for _, ci := range existingJoin {
		existingClients = append(existingClients, models.Client{ConfigJSON: ci.ConfigJSON})
	}
	return generateClientConfigJSON(inb, emailOrName, maxDevices, existingClients)
}
