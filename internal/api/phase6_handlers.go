package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"mixgate/internal/auth"
	"mixgate/internal/backup"
	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/events"
	"mixgate/internal/integrations/mixgatefed"
	"mixgate/internal/integrations/threexui"
	"mixgate/internal/middleware"
	"mixgate/internal/models"
	"mixgate/internal/netsec"
	"mixgate/internal/publicapi"
	"mixgate/internal/telegrambot"
	"mixgate/internal/tlsmgr"
)

type createAPIKeyRequest struct {
	Name         string   `json:"name"`
	AdminID      int64    `json:"admin_id"`
	Scopes       []string `json:"scopes"`
	RateLimitRPM int      `json:"rate_limit_rpm"`
	ExpiresAt    string   `json:"expires_at"`
	Enabled      *bool    `json:"enabled"`
}

type updateAPIKeyRequest struct {
	Name         *string  `json:"name"`
	Scopes       []string `json:"scopes"`
	RateLimitRPM *int     `json:"rate_limit_rpm"`
	ExpiresAt    *string  `json:"expires_at"`
	Enabled      *bool    `json:"enabled"`
}

func validateScopes(scopes []string) ([]string, error) {
	if len(scopes) == 0 {
		return nil, errors.New("at least one scope is required")
	}
	seen := make(map[string]bool, len(scopes))
	out := make([]string, 0, len(scopes))
	for _, raw := range scopes {
		sc := strings.TrimSpace(raw)
		if !publicapi.IsValidScope(sc) {
			return nil, fmt.Errorf("invalid scope: %s", sc)
		}
		if !seen[sc] {
			seen[sc] = true
			out = append(out, sc)
		}
	}
	return out, nil
}

func (s *Server) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := s.store.ListAPIKeys(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list API keys")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"keys":             keys,
		"available_scopes": publicapi.AllScopes,
	})
}

func (s *Server) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	caller, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var req createAPIKeyRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid API key payload")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	scopes, err := validateScopes(req.Scopes)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	targetAdminID := req.AdminID
	if targetAdminID <= 0 {
		targetAdminID = caller.ID
	}
	targetAdmin, err := s.store.GetAdminByID(r.Context(), targetAdminID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "target admin not found")
		return
	}
	if targetAdmin.Role != models.RoleSuperAdmin {
		for _, sc := range scopes {
			if sc == publicapi.ScopeAdminsWrite {
				writeError(w, http.StatusBadRequest, "admins:write scope can only be granted to super-admin keys")
				return
			}
		}
	}

	rpm := req.RateLimitRPM
	if rpm <= 0 {
		rpm = 120
	}
	if rpm > 60000 {
		rpm = 60000
	}
	var expiresAt *time.Time
	if strings.TrimSpace(req.ExpiresAt) != "" {
		t, parseErr := time.Parse(time.RFC3339, strings.TrimSpace(req.ExpiresAt))
		if parseErr != nil {
			writeError(w, http.StatusBadRequest, "expires_at must be RFC3339")
			return
		}
		utc := t.UTC()
		expiresAt = &utc
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	rawHex, err := crypto.RandomTokenHex(24)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate API key")
		return
	}
	rawKey := publicapi.KeyPrefix + rawHex
	prefix := rawKey
	if len(prefix) > 14 {
		prefix = prefix[:14]
	}

	id, err := s.store.CreateAPIKey(r.Context(), &models.APIKey{
		AdminID:      targetAdmin.ID,
		Name:         req.Name,
		KeyHash:      crypto.SHA256Hex(rawKey),
		KeyPrefix:    prefix,
		Scopes:       scopes,
		RateLimitRPM: rpm,
		Enabled:      enabled,
		ExpiresAt:    expiresAt,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create API key")
		return
	}
	created, err := s.store.GetAPIKeyByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load created API key")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"key":     created,
		"raw_key": rawKey,
	})
}

func (s *Server) handleUpdateAPIKey(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid API key id")
		return
	}
	existing, err := s.store.GetAPIKeyByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "API key not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load API key")
		return
	}
	var req updateAPIKeyRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid update payload")
		return
	}
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		existing.Name = strings.TrimSpace(*req.Name)
	}
	if req.Scopes != nil {
		scopes, vErr := validateScopes(req.Scopes)
		if vErr != nil {
			writeError(w, http.StatusBadRequest, vErr.Error())
			return
		}
		owner, oErr := s.store.GetAdminByID(r.Context(), existing.AdminID)
		if oErr == nil && owner.Role != models.RoleSuperAdmin {
			for _, sc := range scopes {
				if sc == publicapi.ScopeAdminsWrite {
					writeError(w, http.StatusBadRequest, "admins:write scope can only be granted to super-admin keys")
					return
				}
			}
		}
		existing.Scopes = scopes
	}
	if req.RateLimitRPM != nil {
		if *req.RateLimitRPM < 1 || *req.RateLimitRPM > 60000 {
			writeError(w, http.StatusBadRequest, "rate_limit_rpm must be between 1 and 60000")
			return
		}
		existing.RateLimitRPM = *req.RateLimitRPM
	}
	if req.ExpiresAt != nil {
		raw := strings.TrimSpace(*req.ExpiresAt)
		if raw == "" {
			existing.ExpiresAt = nil
		} else {
			t, pErr := time.Parse(time.RFC3339, raw)
			if pErr != nil {
				writeError(w, http.StatusBadRequest, "expires_at must be RFC3339")
				return
			}
			utc := t.UTC()
			existing.ExpiresAt = &utc
		}
	}
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}
	if err := s.store.UpdateAPIKey(r.Context(), existing); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update API key")
		return
	}
	updated, err := s.store.GetAPIKeyByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reload API key")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"key": updated})
}

func (s *Server) handleDeleteAPIKey(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid API key id")
		return
	}
	if err := s.store.DeleteAPIKey(r.Context(), id); err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "API key not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete API key")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

type createWebhookRequest struct {
	Name    string   `json:"name"`
	URL     string   `json:"url"`
	Secret  string   `json:"secret"`
	Events  []string `json:"events"`
	Enabled *bool    `json:"enabled"`
}

type updateWebhookRequest struct {
	Name    *string  `json:"name"`
	URL     *string  `json:"url"`
	Secret  *string  `json:"secret"`
	Events  []string `json:"events"`
	Enabled *bool    `json:"enabled"`
}

func validateWebhookURLAndEvents(rawURL string, evs []string, opts netsec.Options) (string, []string, error) {
	u, err := netsec.ValidateURL(rawURL, opts)
	if err != nil {
		return "", nil, fmt.Errorf("invalid webhook url: %w", err)
	}
	if len(evs) == 0 {
		return "", nil, errors.New("at least one event is required")
	}
	seen := make(map[string]bool, len(evs))
	out := make([]string, 0, len(evs))
	for _, raw := range evs {
		ev := strings.TrimSpace(raw)
		if ev != "*" && !events.IsValidType(ev) {
			return "", nil, fmt.Errorf("invalid event type: %s", ev)
		}
		if !seen[ev] {
			seen[ev] = true
			out = append(out, ev)
		}
	}
	return u.String(), out, nil
}

func (s *Server) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListWebhooks(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list webhooks")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"webhooks":         list,
		"available_events": events.AllTypes,
	})
}

func (s *Server) handleCreateWebhook(w http.ResponseWriter, r *http.Request) {
	var req createWebhookRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid webhook payload")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	cleanURL, cleanEvents, err := validateWebhookURLAndEvents(req.URL, req.Events, s.netsecOptions())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	secret := strings.TrimSpace(req.Secret)
	if secret == "" {
		hexPart, genErr := crypto.RandomTokenHex(24)
		if genErr != nil {
			writeError(w, http.StatusInternalServerError, "failed to generate webhook secret")
			return
		}
		secret = "whsec_" + hexPart
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	id, err := s.store.CreateWebhook(r.Context(), &models.Webhook{
		Name:    req.Name,
		URL:     cleanURL,
		Secret:  secret,
		Events:  cleanEvents,
		Enabled: enabled,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create webhook")
		return
	}
	created, err := s.store.GetWebhookByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load created webhook")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"webhook":    created,
		"raw_secret": secret,
	})
}

func (s *Server) handleUpdateWebhook(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid webhook id")
		return
	}
	existing, err := s.store.GetWebhookByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "webhook not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load webhook")
		return
	}
	var req updateWebhookRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid update payload")
		return
	}
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		existing.Name = strings.TrimSpace(*req.Name)
	}
	nextURL := existing.URL
	if req.URL != nil {
		nextURL = *req.URL
	}
	nextEvents := existing.Events
	if req.Events != nil {
		nextEvents = req.Events
	}
	cleanURL, cleanEvents, vErr := validateWebhookURLAndEvents(nextURL, nextEvents, s.netsecOptions())
	if vErr != nil {
		writeError(w, http.StatusBadRequest, vErr.Error())
		return
	}
	existing.URL = cleanURL
	existing.Events = cleanEvents
	if req.Secret != nil && strings.TrimSpace(*req.Secret) != "" {
		existing.Secret = strings.TrimSpace(*req.Secret)
	}
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}
	if err := s.store.UpdateWebhook(r.Context(), existing); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update webhook")
		return
	}
	updated, err := s.store.GetWebhookByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reload webhook")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"webhook": updated})
}

func (s *Server) handleDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid webhook id")
		return
	}
	if err := s.store.DeleteWebhook(r.Context(), id); err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "webhook not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete webhook")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

func (s *Server) handleTestWebhook(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid webhook id")
		return
	}
	hook, err := s.store.GetWebhookByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "webhook not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load webhook")
		return
	}
	disp := s.hooks
	tempDisp := false
	if disp == nil {
		disp = publicapi.NewWebhookDispatcherWithOptions(s.store, 1, s.netsecOptions())
		disp.SetRetryPolicy(1, 0)
		tempDisp = true
	}
	if tempDisp {
		defer disp.Stop()
	}
	status, sendErr := disp.SendTest(r.Context(), *hook)
	if sendErr != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":       sendErr.Error(),
			"status_code": status,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "delivered",
		"status_code": status,
	})
}

func (s *Server) handleGetSSLSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	renewal := s.tlsMgr.RenewalState()
	writeJSON(w, http.StatusOK, map[string]any{
		"ssl":                s.tlsMgr.LoadConfig(ctx),
		"certificates":       s.tlsMgr.Status(ctx),
		"last_renewal_error": renewal.LastError,
		"last_renewal_at":    renewal.LastAttemptAt,
		"renewal":            renewal,
	})
}

func (s *Server) handleUpdateSSLSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode        string `json:"mode"`
		CertPath    string `json:"cert_path"`
		KeyPath     string `json:"key_path"`
		SubCertPath string `json:"sub_cert_path"`
		SubKeyPath  string `json:"sub_key_path"`
		ACMEEmail   string `json:"acme_email"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid SSL settings payload")
		return
	}
	err := s.tlsMgr.Update(r.Context(), tlsmgr.UpdateRequest{
		Mode:        req.Mode,
		CertPath:    strings.TrimSpace(req.CertPath),
		KeyPath:     strings.TrimSpace(req.KeyPath),
		SubCertPath: strings.TrimSpace(req.SubCertPath),
		SubKeyPath:  strings.TrimSpace(req.SubKeyPath),
		ACMEEmail:   strings.TrimSpace(req.ACMEEmail),
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.handleGetSSLSettings(w, r)
}

func (s *Server) handleUploadSSLCert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Target  string `json:"target"`
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid PEM upload payload")
		return
	}
	target := strings.TrimSpace(req.Target)
	if target == "" {
		target = "panel"
	}
	if err := s.tlsMgr.Upload(r.Context(), target, req.CertPEM, req.KeyPEM); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.handleGetSSLSettings(w, r)
}

func (s *Server) handleIssueACMESSL(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PanelDomain      string `json:"panel_domain"`
		SubDomain        string `json:"sub_domain"`
		ACMEEmail        string `json:"acme_email"`
		StrictDomainLock *bool  `json:"strict_domain_lock"`
	}
	_ = decodeJSON(r, &req)
	ctx := r.Context()

	panelDomain := strings.TrimSpace(req.PanelDomain)
	if panelDomain == "" {
		panelDomain = strings.TrimSpace(s.store.GetSettingOrDefault(ctx, "panel_domain", s.cfg.PanelDomain))
	}
	subDomain := strings.TrimSpace(req.SubDomain)
	if subDomain == "" {
		subDomain = strings.TrimSpace(s.store.GetSettingOrDefault(ctx, "sub_domain", s.cfg.SubDomain))
	}
	email := strings.TrimSpace(req.ACMEEmail)
	if email == "" {
		email = strings.TrimSpace(s.store.GetSettingOrDefault(ctx, "ssl_acme_email", ""))
	}
	strictLock := strings.EqualFold(s.store.GetSettingOrDefault(ctx, "strict_domain_lock", "true"), "true")
	if req.StrictDomainLock != nil {
		strictLock = *req.StrictDomainLock
	}
	panelPort, _ := strconv.Atoi(s.store.GetSettingOrDefault(ctx, "panel_port", strconv.Itoa(s.cfg.PanelPort)))
	if panelPort <= 0 {
		panelPort = s.cfg.PanelPort
	}
	subPort, _ := strconv.Atoi(s.store.GetSettingOrDefault(ctx, "sub_port", strconv.Itoa(s.cfg.SubPort)))
	if subPort <= 0 {
		subPort = s.cfg.SubPort
	}

	res, err := s.tlsMgr.IssueACMEWithResult(ctx, panelDomain, email, subDomain, panelPort, subPort, strictLock, s.cfg.PublicIP)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":           err.Error(),
			"installed_nginx": res.InstalledNginx,
			"nginx_applied":   res.NginxApplied,
			"certificates":    res.Certificates,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ssl":             s.tlsMgr.LoadConfig(ctx),
		"certificates":    res.Certificates,
		"installed_nginx": res.InstalledNginx,
		"nginx_applied":   res.NginxApplied,
		"message":         res.Message,
	})
}

func (s *Server) handleGetTelegramSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	cfg := telegrambot.Load(ctx, s.store)
	cfg.BotToken = ""
	logs, _ := s.store.ListNotificationLogs(ctx, "", 30)
	writeJSON(w, http.StatusOK, map[string]any{
		"telegram": cfg,
		"logs":     logs,
	})
}

func (s *Server) handleUpdateTelegramSettings(w http.ResponseWriter, r *http.Request) {
	var req telegrambot.Settings
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid telegram settings payload")
		return
	}
	if err := telegrambot.Save(r.Context(), s.store, req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.handleGetTelegramSettings(w, r)
}

func (s *Server) handleTelegramTestReport(w http.ResponseWriter, r *http.Request) {
	if err := s.tgBot.SendReport(r.Context(), false); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "sent"})
}

func (s *Server) handleTelegramSendBackup(w http.ResponseWriter, r *http.Request) {
	if err := s.tgBot.SendBackup(r.Context()); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "sent"})
}

func (s *Server) handleListNotifications(w http.ResponseWriter, r *http.Request) {
	channel := strings.TrimSpace(r.URL.Query().Get("channel"))
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 {
			writeError(w, http.StatusBadRequest, "limit must be a positive integer")
			return
		}
		limit = v
	}
	if limit > 500 {
		limit = 500
	}
	logs, err := s.store.ListNotificationLogs(r.Context(), channel, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load notification logs")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}

func (s *Server) handleGetBackupInfo(w http.ResponseWriter, r *http.Request) {
	hasPass := s.store.GetSettingOrDefault(r.Context(), telegrambot.KeyBackupPassphrase, "") != ""
	writeJSON(w, http.StatusOK, map[string]any{
		"has_passphrase": hasPass,
	})
}

func (s *Server) handleUpdateBackupPassphrase(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Passphrase string `json:"passphrase"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	pass := strings.TrimSpace(req.Passphrase)
	if pass != "" && len(pass) < 8 {
		writeError(w, http.StatusBadRequest, "backup passphrase must be empty or at least 8 characters")
		return
	}
	if err := s.store.SetSetting(r.Context(), telegrambot.KeyBackupPassphrase, pass, true); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save backup passphrase")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"has_passphrase": pass != "",
	})
}

func (s *Server) handleDownloadBackup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	passphrase := strings.TrimSpace(r.Header.Get("X-Backup-Passphrase"))
	if passphrase == "" {
		passphrase = s.store.GetSettingOrDefault(ctx, telegrambot.KeyBackupPassphrase, "")
	}
	res, err := backup.Create(ctx, s.store, passphrase)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create backup: "+err.Error())
		return
	}
	if caller, ok := middleware.AuthAdminFromContext(ctx); ok {
		id := caller.ID
		_ = s.store.InsertAuditLog(ctx, &id, "backup.download", "backup", res.Filename, auth.ClientIP(r), map[string]any{
			"sha256": res.SHA256,
			"bytes":  len(res.Data),
		})
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", res.Filename))
	w.Header().Set("X-Backup-SHA256", res.SHA256)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(res.Data)
}

func (s *Server) handleRestoreBackup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	const maxUpload = 64 << 20
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload)

	var data []byte
	passphrase := strings.TrimSpace(r.Header.Get("X-Backup-Passphrase"))

	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			if isMaxBytesError(err) {
				writeError(w, http.StatusRequestEntityTooLarge, "backup upload exceeds maximum size of 64 MB")
				return
			}
			writeError(w, http.StatusBadRequest, "invalid multipart backup upload")
			return
		}
		defer func() {
			if r.MultipartForm != nil {
				_ = r.MultipartForm.RemoveAll()
			}
		}()
		if formPass := strings.TrimSpace(r.FormValue("passphrase")); formPass != "" {
			passphrase = formPass
		}
		file, _, err := r.FormFile("file")
		if err != nil {
			writeError(w, http.StatusBadRequest, "missing backup file field")
			return
		}
		defer file.Close()
		var readErr error
		data, readErr = io.ReadAll(io.LimitReader(file, maxUpload+1))
		if readErr != nil {
			if isMaxBytesError(readErr) {
				writeError(w, http.StatusRequestEntityTooLarge, "backup upload exceeds maximum size of 64 MB")
				return
			}
			writeError(w, http.StatusBadRequest, "failed to read uploaded backup")
			return
		}
		if len(data) > maxUpload {
			writeError(w, http.StatusRequestEntityTooLarge, "backup upload exceeds maximum size of 64 MB")
			return
		}
	} else {
		var readErr error
		data, readErr = io.ReadAll(r.Body)
		if readErr != nil {
			if isMaxBytesError(readErr) {
				writeError(w, http.StatusRequestEntityTooLarge, "backup payload exceeds maximum size of 64 MB")
				return
			}
			writeError(w, http.StatusBadRequest, "failed to read backup payload")
			return
		}
	}

	if len(data) == 0 {
		writeError(w, http.StatusBadRequest, "empty backup payload")
		return
	}
	if passphrase == "" {
		passphrase = s.store.GetSettingOrDefault(ctx, telegrambot.KeyBackupPassphrase, "")
	}

	if err := backup.Restore(ctx, s.store, passphrase, data); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if caller, ok := middleware.AuthAdminFromContext(ctx); ok {
		id := caller.ID
		_ = s.store.InsertAuditLog(ctx, &id, "backup.restore", "database", "main", auth.ClientIP(r), map[string]any{
			"bytes": len(data),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "restored"})
}

func (s *Server) bindRemoteClientForPublicAPI(
	ctx context.Context,
	_ *models.Admin,
	localClientID int64,
	panelID int64,
	remoteInboundID string,
	email string,
	trafficLimit int64,
	expiry *time.Time,
	maxDevices int,
) error {
	panel, err := s.store.GetNodePanelByID(ctx, panelID)
	if err != nil {
		return errors.New("remote node panel not found")
	}
	if panel.PermissionLevel == models.PermReadOnly {
		return errors.New("remote node panel is read_only")
	}
	creds, err := s.store.DecryptPanelCredentials(panel.CredentialsEnc)
	if err != nil {
		return errors.New("failed to decrypt remote node panel credentials")
	}
	inbID, err := strconv.ParseInt(strings.TrimSpace(remoteInboundID), 10, 64)
	if err != nil || inbID <= 0 {
		return errors.New("invalid remote_inbound_id")
	}
	enabled := true

	if panel.PanelType == models.PanelTypeMixGate {
		client, cErr := s.newMixGateClient(panel, creds)
		if cErr != nil {
			return cErr
		}
		expStr := ""
		if expiry != nil {
			expStr = expiry.UTC().Format(time.RFC3339)
		}
		created, cErr := client.CreateClient(ctx, mixgatefed.CreateClientRequest{
			InboundID:         inbID,
			EmailOrName:       email,
			TrafficLimitBytes: trafficLimit,
			ExpiryTime:        expStr,
			MaxDevices:        maxDevices,
			Enabled:           &enabled,
		})
		if cErr != nil {
			return cErr
		}
		var links []string
		if exp, expErr := client.ExportClient(ctx, created.ID); expErr == nil && exp != nil {
			if exp.PrimaryURI != "" {
				links = append(links, exp.PrimaryURI)
			}
			for _, cfg := range exp.Configs {
				if cfg.ShareURI != "" && cfg.ShareURI != exp.PrimaryURI {
					links = append(links, cfg.ShareURI)
				}
			}
		}
		_, err = s.store.CreateRemoteClientBinding(ctx, &models.RemoteClientBinding{
			ClientID:        localClientID,
			NodePanelID:     panel.ID,
			RemoteInboundID: remoteInboundID,
			RemoteClientID:  strconv.FormatInt(created.ID, 10),
			RemoteEmail:     created.EmailOrName,
			ShareLinks:      links,
			Enabled:         true,
		})
		return err
	}

	client, err := s.new3xUIClient(panel, creds)
	if err != nil {
		return err
	}
	inb, err := client.GetInbound(ctx, inbID)
	if err != nil {
		return err
	}
	var expMs int64
	if expiry != nil {
		expMs = expiry.UnixMilli()
	}
	clientUUID := uuid.NewString()
	subID, _ := crypto.RandomTokenHex(8)
	spec := threexui.ClientSpec{
		ID:         clientUUID,
		UUID:       clientUUID,
		Email:      email,
		TotalGB:    trafficLimit,
		ExpiryTime: expMs,
		LimitIP:    maxDevices,
		Enable:     true,
		SubID:      subID,
	}
	proto := strings.ToLower(strings.TrimSpace(inb.Protocol))
	if proto == "trojan" || proto == "shadowsocks" {
		pwd, _ := crypto.RandomPassword(18)
		spec.Password = pwd
	}
	if err := client.AddClient(ctx, inbID, spec); err != nil {
		return err
	}
	refreshedInb, _ := client.GetInbound(ctx, inbID)
	links, _ := client.GetClientShareLinks(ctx, email, refreshedInb)
	remoteClientKey := threexui.ClientKeyForSpec(inb.Protocol, spec)
	_, err = s.store.CreateRemoteClientBinding(ctx, &models.RemoteClientBinding{
		ClientID:        localClientID,
		NodePanelID:     panel.ID,
		RemoteInboundID: remoteInboundID,
		RemoteClientID:  remoteClientKey,
		RemoteEmail:     email,
		ShareLinks:      links,
		Enabled:         true,
	})
	return err
}
