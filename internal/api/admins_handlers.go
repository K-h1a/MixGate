package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"mixgate/internal/config"
	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/models"
)

type createAdminRequest struct {
	Username          string                  `json:"username"`
	Password          string                  `json:"password"`
	CustomPath        string                  `json:"custom_path"`
	Permissions       models.AdminPermissions `json:"permissions"`
	TrafficLimitBytes int64                   `json:"traffic_limit_bytes"`
	MaxClients        int64                   `json:"max_clients"`
	ExpiresAt         *string                 `json:"expires_at"`
	Enabled           *bool                   `json:"enabled"`
}

type updateAdminRequest struct {
	Username          string                  `json:"username"`
	CustomPath        string                  `json:"custom_path"`
	Permissions       models.AdminPermissions `json:"permissions"`
	TrafficLimitBytes int64                   `json:"traffic_limit_bytes"`
	MaxClients        int64                   `json:"max_clients"`
	ExpiresAt         *string                 `json:"expires_at"`
	Enabled           bool                    `json:"enabled"`
}

type resetPasswordRequest struct {
	NewPassword string `json:"new_password"`
}

func (s *Server) handleListAdmins(w http.ResponseWriter, r *http.Request) {
	admins, err := s.store.ListAdmins(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list admins")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"admins": admins,
	})
}

func (s *Server) handleCreateAdmin(w http.ResponseWriter, r *http.Request) {
	var req createAdminRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	username := strings.TrimSpace(req.Username)
	if len(username) < 3 || len(username) > 64 {
		writeError(w, http.StatusBadRequest, "username must be between 3 and 64 characters")
		return
	}

	customPath, err := config.NormalizeCustomPath(req.CustomPath)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.TrafficLimitBytes < 0 || req.MaxClients < 0 {
		writeError(w, http.StatusBadRequest, "quota limits must be 0 (unlimited) or positive")
		return
	}

	passHash, err := crypto.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	expiresAt, err := parseOptionalExpiry(req.ExpiresAt)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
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

	admin := &models.Admin{
		Username:          username,
		PasswordHash:      passHash,
		Role:              models.RoleReseller,
		CustomPath:        customPath,
		Permissions:       req.Permissions,
		TrafficLimitBytes: req.TrafficLimitBytes,
		MaxClients:        req.MaxClients,
		ExpiresAt:         expiresAt,
		Enabled:           enabled,
	}

	id, err := s.store.CreateAdmin(r.Context(), admin)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, "username or custom path already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create admin")
		return
	}

	created, err := s.store.GetAdminByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load created admin")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"admin": created})
}

func (s *Server) handleUpdateAdmin(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid admin id")
		return
	}

	existing, err := s.store.GetAdminByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "admin not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to fetch admin")
		return
	}

	var req updateAdminRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	username := strings.TrimSpace(req.Username)
	if len(username) < 3 || len(username) > 64 {
		writeError(w, http.StatusBadRequest, "username must be between 3 and 64 characters")
		return
	}

	customPath, err := config.NormalizeCustomPath(req.CustomPath)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.TrafficLimitBytes < 0 || req.MaxClients < 0 {
		writeError(w, http.StatusBadRequest, "quota limits must be 0 (unlimited) or positive")
		return
	}

	expiresAt, err := parseOptionalExpiry(req.ExpiresAt)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if existing.Role == models.RoleSuperAdmin && !req.Enabled {
		writeError(w, http.StatusBadRequest, "cannot disable super admin account")
		return
	}

	existing.Username = username
	existing.CustomPath = customPath
	existing.Permissions = req.Permissions
	existing.TrafficLimitBytes = req.TrafficLimitBytes
	existing.MaxClients = req.MaxClients
	existing.ExpiresAt = expiresAt
	existing.Enabled = req.Enabled

	if err := s.store.UpdateAdmin(r.Context(), existing); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, "username or custom path already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update admin")
		return
	}

	updated, err := s.store.GetAdminByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load updated admin")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"admin": updated})
}

func (s *Server) handleResetAdminPassword(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid admin id")
		return
	}

	var req resetPasswordRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	passHash, err := crypto.HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.store.UpdateAdminPassword(r.Context(), id, passHash); err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "admin not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to reset password")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"status": "password_reset"})
}

func (s *Server) handleDeleteAdmin(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid admin id")
		return
	}

	existing, err := s.store.GetAdminByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "admin not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to fetch admin")
		return
	}
	if existing.Role == models.RoleSuperAdmin {
		writeError(w, http.StatusBadRequest, "cannot delete super admin account")
		return
	}

	if err := s.store.DeleteAdmin(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete admin")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

func parseOptionalExpiry(raw *string) (*time.Time, error) {
	if raw == nil || strings.TrimSpace(*raw) == "" {
		return nil, nil
	}
	val := strings.TrimSpace(*raw)
	layouts := []string{time.RFC3339, "2006-01-02"}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, val); err == nil {
			utc := t.UTC()
			return &utc, nil
		}
	}
	return nil, errors.New("expires_at must be RFC3339 or YYYY-MM-DD")
}
