package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/middleware"
	"mixgate/internal/models"
	"mixgate/internal/nginxmgr"
	"mixgate/internal/nodeagent/xray"
	"mixgate/internal/subserver"
)

var (
	validPanelPathSegmentRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{2,48}$`)
	reservedPanelPaths      = map[string]bool{
		"api":     true,
		"sub":     true,
		"assets":  true,
		"agent":   true,
		"health":  true,
		"version": true,
		"login":   true,
		"logout":  true,
		"static":  true,
		"public":  true,
		"ws":      true,
	}
)

type updateSettingsRequest struct {
	PanelDomain              string  `json:"panel_domain"`
	SubDomain                string  `json:"sub_domain"`
	StrictDomainLock         *bool   `json:"strict_domain_lock"`
	PanelPort                int     `json:"panel_port"`
	SubPort                  int     `json:"sub_port"`
	GlobalDNS                string  `json:"global_dns"`
	PanelEnabled             bool    `json:"panel_enabled"`
	SubTheme                 string  `json:"sub_theme"`
	SubBrandTitle            *string `json:"sub_brand_title"`
	SubSupportURL            *string `json:"sub_support_url"`
	SubAnnouncement          *string `json:"sub_announcement"`
	SubCustomTemplateEnabled *bool   `json:"sub_custom_template_enabled"`
	AutoConfigProfile        *string `json:"autoconfig_default_profile"`
	AutoUpdateAgents         *bool   `json:"auto_update_agents"`
	EngineStealthAlias       *string `json:"engine_stealth_alias"`
	AntiBanBlockPrivate      *bool   `json:"antiban_block_private"`
	AntiBanBlockBitTorrent   *bool   `json:"antiban_block_bittorrent"`
	AntiBanBlockAbusePorts   *bool   `json:"antiban_block_abuse_ports"`
	RemarkModel              *string `json:"remark_model"`
	RemarkPreset             *string `json:"remark_preset"`
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	panelDomain := s.store.GetSettingOrDefault(ctx, "panel_domain", s.cfg.PanelDomain)
	subDomain := s.store.GetSettingOrDefault(ctx, "sub_domain", s.cfg.SubDomain)
	strictDomainLock := strings.EqualFold(s.store.GetSettingOrDefault(ctx, "strict_domain_lock", "false"), "true")
	panelPath := middleware.BasePathFromContext(ctx)
	if authAdmin, ok := middleware.AuthAdminFromContext(ctx); ok && authAdmin.CustomPath != "" {
		panelPath = authAdmin.CustomPath
	}
	panelPortStr := s.store.GetSettingOrDefault(ctx, "panel_port", strconv.Itoa(s.cfg.PanelPort))
	subPortStr := s.store.GetSettingOrDefault(ctx, "sub_port", strconv.Itoa(s.cfg.SubPort))
	globalDNS := s.store.GetSettingOrDefault(ctx, "global_dns", "1.1.1.1, 8.8.8.8")
	panelEnabledStr := s.store.GetSettingOrDefault(ctx, "panel_enabled", "true")
	subTheme := subserver.NormalizeTheme(s.store.GetSettingOrDefault(ctx, "sub_theme", subserver.ThemeLinearDark))
	subBrand := s.store.GetSettingOrDefault(ctx, "sub_brand_title", "MixGate")
	subSupport := s.store.GetSettingOrDefault(ctx, "sub_support_url", "")
	subAnnouncement := s.store.GetSettingOrDefault(ctx, "sub_announcement", "")
	customHTML := s.store.GetSettingOrDefault(ctx, subserver.SettingCustomTemplateHTML, "")
	hasCustomTemplate := strings.TrimSpace(customHTML) != ""
	customTemplateEnabled := hasCustomTemplate && strings.EqualFold(s.store.GetSettingOrDefault(ctx, subserver.SettingCustomTemplateEnabled, "false"), "true")
	autoProfile := s.store.GetSettingOrDefault(ctx, "autoconfig_default_profile", "balanced")
	autoUpdateAgents := !strings.EqualFold(s.store.GetSettingOrDefault(ctx, "auto_update_agents", "true"), "false")
	engineAlias := xray.ValidateEngineAlias(s.store.GetSettingOrDefault(ctx, "engine_stealth_alias", xray.DefaultStealthAlias))
	antiBanPrivate := !strings.EqualFold(s.store.GetSettingOrDefault(ctx, "antiban_block_private", "true"), "false")
	antiBanTorrent := !strings.EqualFold(s.store.GetSettingOrDefault(ctx, "antiban_block_bittorrent", "true"), "false")
	antiBanPorts := !strings.EqualFold(s.store.GetSettingOrDefault(ctx, "antiban_block_abuse_ports", "true"), "false")
	remarkModel := NormalizeRemarkModel(s.store.GetSettingOrDefault(ctx, "remark_model", DefaultRemarkModel))
	remarkPreset := strings.TrimSpace(s.store.GetSettingOrDefault(ctx, "remark_preset", DefaultRemarkPreset))
	if remarkPreset == "" {
		remarkPreset = DefaultRemarkPreset
	}

	panelPort, err := strconv.Atoi(panelPortStr)
	if err != nil || panelPort <= 0 {
		panelPort = s.cfg.PanelPort
	}
	subPort, err := strconv.Atoi(subPortStr)
	if err != nil || subPort <= 0 {
		subPort = s.cfg.SubPort
	}

	useTLS := subserver.TLSEnabled(ctx, s.store, s.cfg)
	effectiveHost := subserver.ResolveSubHost(subDomain, panelDomain, s.cfg.PublicIP)
	effectiveURL := subserver.ResolveSubURL(subDomain, panelDomain, s.cfg.PublicIP, subPort, useTLS)

	settings := models.PanelSettings{
		PanelDomain:              panelDomain,
		SubDomain:                subDomain,
		StrictDomainLock:         strictDomainLock,
		PanelPath:                panelPath,
		EffectiveSubHost:         effectiveHost,
		EffectiveSubURL:          effectiveURL,
		PanelPort:                panelPort,
		SubPort:                  subPort,
		GlobalDNS:                globalDNS,
		PanelEnabled:             panelEnabledStr != "false",
		SubTheme:                 subTheme,
		SubBrandTitle:            subBrand,
		SubSupportURL:            subSupport,
		SubAnnouncement:          subAnnouncement,
		SubCustomTemplateEnabled: customTemplateEnabled,
		HasCustomSubTemplate:     hasCustomTemplate,
		AutoConfigProfile:        autoProfile,
		AutoUpdateAgents:         autoUpdateAgents,
		EngineStealthAlias:       engineAlias,
		AntiBanBlockPrivate:      antiBanPrivate,
		AntiBanBlockBitTorrent:   antiBanTorrent,
		AntiBanBlockAbusePorts:   antiBanPorts,
		RemarkModel:              remarkModel,
		RemarkPreset:             remarkPreset,
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"settings":  settings,
		"public_ip": s.cfg.PublicIP,
	})
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var req updateSettingsRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.PanelPort < 1 || req.PanelPort > 65535 || req.SubPort < 1 || req.SubPort > 65535 {
		writeError(w, http.StatusBadRequest, "panel_port and sub_port must be between 1 and 65535")
		return
	}
	if req.PanelPort == req.SubPort {
		writeError(w, http.StatusBadRequest, "panel_port and sub_port must be different")
		return
	}

	ctx := r.Context()
	updates := map[string]string{
		"panel_domain":  strings.TrimSpace(req.PanelDomain),
		"sub_domain":    strings.TrimSpace(req.SubDomain),
		"panel_port":    strconv.Itoa(req.PanelPort),
		"sub_port":      strconv.Itoa(req.SubPort),
		"global_dns":    strings.TrimSpace(req.GlobalDNS),
		"panel_enabled": strconv.FormatBool(req.PanelEnabled),
		"sub_theme":     subserver.NormalizeTheme(req.SubTheme),
	}
	if req.StrictDomainLock != nil {
		updates["strict_domain_lock"] = strconv.FormatBool(*req.StrictDomainLock)
	}
	if req.SubBrandTitle != nil {
		updates["sub_brand_title"] = strings.TrimSpace(*req.SubBrandTitle)
	}
	if req.SubSupportURL != nil {
		support := strings.TrimSpace(*req.SubSupportURL)
		if support != "" && !strings.HasPrefix(support, "https://") && !strings.HasPrefix(support, "http://") && !strings.HasPrefix(support, "tg://") {
			writeError(w, http.StatusBadRequest, "sub_support_url must start with https://, http://, or tg://")
			return
		}
		updates["sub_support_url"] = support
	}
	if req.SubAnnouncement != nil {
		updates["sub_announcement"] = strings.TrimSpace(*req.SubAnnouncement)
	}
	if req.SubCustomTemplateEnabled != nil {
		if *req.SubCustomTemplateEnabled {
			existing := strings.TrimSpace(s.store.GetSettingOrDefault(ctx, subserver.SettingCustomTemplateHTML, ""))
			if existing == "" {
				writeError(w, http.StatusBadRequest, "upload or save a custom HTML template before enabling custom template mode")
				return
			}
			updates[subserver.SettingCustomTemplateEnabled] = "true"
		} else {
			updates[subserver.SettingCustomTemplateEnabled] = "false"
		}
	}
	if req.AutoConfigProfile != nil {
		prof := strings.TrimSpace(*req.AutoConfigProfile)
		if prof == "" {
			prof = "balanced"
		}
		updates["autoconfig_default_profile"] = prof
	}
	needNodeSync := false
	if req.AutoUpdateAgents != nil {
		updates["auto_update_agents"] = strconv.FormatBool(*req.AutoUpdateAgents)
	}
	if req.EngineStealthAlias != nil {
		alias := strings.TrimSpace(*req.EngineStealthAlias)
		if alias == "" {
			alias = xray.DefaultStealthAlias
		}
		if !xray.IsValidEngineAlias(alias) {
			writeError(w, http.StatusBadRequest, "engine_stealth_alias must be 1-32 alphanumeric/hyphen characters")
			return
		}
		updates["engine_stealth_alias"] = alias
		needNodeSync = true
	}
	if req.AntiBanBlockPrivate != nil {
		updates["antiban_block_private"] = strconv.FormatBool(*req.AntiBanBlockPrivate)
		needNodeSync = true
	}
	if req.AntiBanBlockBitTorrent != nil {
		updates["antiban_block_bittorrent"] = strconv.FormatBool(*req.AntiBanBlockBitTorrent)
		needNodeSync = true
	}
	if req.AntiBanBlockAbusePorts != nil {
		updates["antiban_block_abuse_ports"] = strconv.FormatBool(*req.AntiBanBlockAbusePorts)
		needNodeSync = true
	}
	if req.RemarkModel != nil {
		updates["remark_model"] = NormalizeRemarkModel(*req.RemarkModel)
	}
	if req.RemarkPreset != nil {
		preset := strings.TrimSpace(*req.RemarkPreset)
		if preset == "" {
			preset = DefaultRemarkPreset
		}
		updates["remark_preset"] = preset
	}

	for key, val := range updates {
		if err := s.store.SetSetting(ctx, key, val, false); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to save settings")
			return
		}
	}

	if needNodeSync && s.hub != nil {
		go s.hub.PushSyncStateAll(ctx)
	}

	s.handleGetSettings(w, r)
}

func (s *Server) handleGetSubTemplate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rawHTML := s.store.GetSettingOrDefault(ctx, subserver.SettingCustomTemplateHTML, "")
	hasTemplate := strings.TrimSpace(rawHTML) != ""
	enabled := hasTemplate && strings.EqualFold(s.store.GetSettingOrDefault(ctx, subserver.SettingCustomTemplateEnabled, "false"), "true")
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":      enabled,
		"has_template": hasTemplate,
		"html":         rawHTML,
		"size_bytes":   len(rawHTML),
		"max_bytes":    subserver.MaxCustomTemplateBytes,
	})
}

func (s *Server) handleUploadSubTemplate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	contentType := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	r.Body = http.MaxBytesReader(w, r.Body, subserver.MaxCustomTemplateBytes)

	var rawHTML string
	enableAfterSave := true

	if strings.HasPrefix(contentType, "multipart/form-data") {
		if err := r.ParseMultipartForm(subserver.MaxCustomTemplateBytes); err != nil {
			if isMaxBytesError(err) {
				writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("template upload exceeds maximum size of %d KB", subserver.MaxCustomTemplateBytes/1024))
				return
			}
			writeError(w, http.StatusBadRequest, "failed to parse multipart upload")
			return
		}
		defer func() {
			if r.MultipartForm != nil {
				_ = r.MultipartForm.RemoveAll()
			}
		}()
		file, header, err := r.FormFile("file")
		if err != nil {
			writeError(w, http.StatusBadRequest, "template file field 'file' is required")
			return
		}
		defer file.Close()
		if header != nil && header.Filename != "" {
			safeName := filepath.Base(strings.TrimSpace(header.Filename))
			lowerName := strings.ToLower(safeName)
			if !strings.HasSuffix(lowerName, ".html") && !strings.HasSuffix(lowerName, ".htm") && !strings.HasSuffix(lowerName, ".tmpl") {
				writeError(w, http.StatusBadRequest, "only .html, .htm, or .tmpl files are supported")
				return
			}
		}
		data, err := io.ReadAll(io.LimitReader(file, subserver.MaxCustomTemplateBytes+1))
		if err != nil {
			if isMaxBytesError(err) {
				writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("template upload exceeds maximum size of %d KB", subserver.MaxCustomTemplateBytes/1024))
				return
			}
			writeError(w, http.StatusBadRequest, "failed to read uploaded file")
			return
		}
		if len(data) > subserver.MaxCustomTemplateBytes {
			writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("template file exceeds maximum size of %d KB", subserver.MaxCustomTemplateBytes/1024))
			return
		}
		if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
			writeError(w, http.StatusBadRequest, "template file must be valid UTF-8 HTML text")
			return
		}
		rawHTML = string(data)
		if rawEnable := strings.TrimSpace(r.FormValue("enabled")); rawEnable != "" {
			enableAfterSave = !strings.EqualFold(rawEnable, "false")
		}
	} else {
		var req struct {
			HTML    string `json:"html"`
			Enabled *bool  `json:"enabled"`
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeDecodeError(w, err, "invalid custom template payload")
			return
		}
		if len(req.HTML) > subserver.MaxCustomTemplateBytes {
			writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("template exceeds maximum size of %d KB", subserver.MaxCustomTemplateBytes/1024))
			return
		}
		rawHTML = req.HTML
		if req.Enabled != nil {
			enableAfterSave = *req.Enabled
		}
	}

	if _, err := subserver.ValidateCustomTemplate(rawHTML); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.store.SetSetting(ctx, subserver.SettingCustomTemplateHTML, rawHTML, false); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to store custom template")
		return
	}
	if err := s.store.SetSetting(ctx, subserver.SettingCustomTemplateEnabled, strconv.FormatBool(enableAfterSave), false); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update custom template flag")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":                      "saved",
		"enabled":                     enableAfterSave,
		"sub_custom_template_enabled": enableAfterSave,
		"size_bytes":                  len(rawHTML),
	})
}

func (s *Server) handleDeleteSubTemplate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := s.store.SetSetting(ctx, subserver.SettingCustomTemplateEnabled, "false", false); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to disable custom template")
		return
	}
	if err := s.store.SetSetting(ctx, subserver.SettingCustomTemplateHTML, "", false); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to clear custom template")
		return
	}
	curTheme := subserver.NormalizeTheme(s.store.GetSettingOrDefault(ctx, "sub_theme", subserver.ThemeLinearDark))
	writeJSON(w, http.StatusOK, map[string]any{
		"status":                      "reset",
		"sub_theme":                   curTheme,
		"sub_custom_template_enabled": false,
	})
}

func (s *Server) handleDownloadStarterSubTemplate(w http.ResponseWriter, r *http.Request) {
	starter := subserver.StarterTemplateHTML()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="mixgate-sub-starter.html"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(starter))
}

func (s *Server) handlePreviewSubTemplate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	view := subserver.LoadViewSettings(ctx, s.store)
	themeParam := strings.TrimSpace(r.URL.Query().Get("theme"))
	lang := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("lang")))
	if lang != "fa" {
		lang = "en"
	}

	if r.Method == http.MethodPost {
		var req struct {
			Theme string `json:"theme"`
			HTML  string `json:"html"`
			Lang  string `json:"lang"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, subserver.MaxCustomTemplateBytes+(64<<10)))
		if err := dec.Decode(&req); err == nil {
			if strings.TrimSpace(req.Theme) != "" {
				themeParam = strings.TrimSpace(req.Theme)
			}
			if strings.TrimSpace(req.HTML) != "" {
				if _, vErr := subserver.ValidateCustomTemplate(req.HTML); vErr != nil {
					writeError(w, http.StatusBadRequest, vErr.Error())
					return
				}
				view.CustomTemplateHTML = req.HTML
				themeParam = "custom"
			}
			if strings.EqualFold(req.Lang, "fa") {
				lang = "fa"
			}
		}
	}

	if themeParam == "" {
		if view.CustomTemplateEnabled {
			themeParam = "custom"
		} else {
			themeParam = view.Theme
		}
	}

	baseURL := subserver.BaseURL(ctx, s.store, s.cfg)
	htmlDoc, err := subserver.RenderPreviewHTML(themeParam, view, baseURL, lang)
	if err != nil {
		writeError(w, http.StatusBadRequest, "preview render failed: "+err.Error())
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Content-Security-Policy", "default-src 'self' data: blob:; style-src 'self' 'unsafe-inline' https:; script-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data: https:; frame-ancestors 'self'")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(htmlDoc))
}

func (s *Server) handleRestartPanel(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "restarting"})
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	if s.restartFn != nil {
		go func() {
			time.Sleep(250 * time.Millisecond)
			s.restartFn()
		}()
	}
}

func (s *Server) handleListAuditLogs(w http.ResponseWriter, r *http.Request) {
	limit := 50
	offset := 0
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
	if raw := r.URL.Query().Get("offset"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "offset must be a non-negative integer")
			return
		}
		offset = v
	}
	search := r.URL.Query().Get("search")

	logs, total, err := s.store.SearchAuditLogs(r.Context(), search, limit, offset)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list audit logs")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"logs":  logs,
		"total": total,
	})
}

type applyNginxRequest struct {
	PanelDomain      string `json:"panel_domain"`
	SubDomain        string `json:"sub_domain"`
	StrictDomainLock *bool  `json:"strict_domain_lock"`
	DryRun           bool   `json:"dry_run"`
}

func (s *Server) handleApplyNginxSettings(w http.ResponseWriter, r *http.Request) {
	var req applyNginxRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ctx := r.Context()
	panelDomain := strings.TrimSpace(req.PanelDomain)
	if panelDomain == "" {
		panelDomain = strings.TrimSpace(s.store.GetSettingOrDefault(ctx, "panel_domain", s.cfg.PanelDomain))
	}
	subDomain := strings.TrimSpace(req.SubDomain)
	if subDomain == "" {
		subDomain = strings.TrimSpace(s.store.GetSettingOrDefault(ctx, "sub_domain", s.cfg.SubDomain))
	}
	strictLock := true
	if req.StrictDomainLock != nil {
		strictLock = *req.StrictDomainLock
	} else if panelDomain == "" && subDomain == "" {
		strictLock = false
	}

	panelPort, _ := strconv.Atoi(s.store.GetSettingOrDefault(ctx, "panel_port", strconv.Itoa(s.cfg.PanelPort)))
	if panelPort <= 0 {
		panelPort = s.cfg.PanelPort
	}
	subPort, _ := strconv.Atoi(s.store.GetSettingOrDefault(ctx, "sub_port", strconv.Itoa(s.cfg.SubPort)))
	if subPort <= 0 {
		subPort = s.cfg.SubPort
	}

	res, err := nginxmgr.ApplyNginxConfig(ctx, nginxmgr.Config{
		PanelDomain:      panelDomain,
		SubDomain:        subDomain,
		PanelPort:        panelPort,
		SubPort:          subPort,
		StrictDomainLock: strictLock,
		CertsDir:         s.tlsMgr.CertsDir(),
		ACMEWebroot:      s.tlsMgr.WebrootDir(),
	}, s.cfg.PublicIP, req.DryRun)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":           err.Error(),
			"installed_nginx": res.InstalledNginx,
			"result":          res,
		})
		return
	}

	if !req.DryRun && res.Applied {
		_ = s.store.SetSetting(ctx, "panel_domain", panelDomain, false)
		_ = s.store.SetSetting(ctx, "sub_domain", subDomain, false)
		_ = s.store.SetSetting(ctx, "strict_domain_lock", strconv.FormatBool(strictLock), false)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"installed_nginx": res.InstalledNginx,
		"result":          res,
	})
}

type updatePanelPathRequest struct {
	PanelPath string `json:"panel_path"`
}

func (s *Server) handleUpdatePanelPath(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok || admin.Role != models.RoleSuperAdmin {
		writeError(w, http.StatusForbidden, "super admin privileges required")
		return
	}

	var req updatePanelPathRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	segment := strings.TrimSpace(req.PanelPath)
	segment = strings.TrimPrefix(segment, "/")
	segment = strings.TrimSuffix(segment, "/")
	if !validPanelPathSegmentRe.MatchString(segment) {
		writeError(w, http.StatusBadRequest, "panel_path must be 3-49 alphanumeric, underscore, or hyphen characters starting with alphanumeric")
		return
	}
	if reservedPanelPaths[strings.ToLower(segment)] {
		writeError(w, http.StatusBadRequest, "panel_path uses a reserved system prefix")
		return
	}

	newPath := "/" + segment
	if existing, err := s.store.GetAdminByCustomPath(r.Context(), newPath); err == nil && existing != nil && existing.ID != admin.ID {
		writeError(w, http.StatusConflict, "panel_path is already assigned to another admin")
		return
	} else if err != nil && !errors.Is(err, database.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "failed to verify panel_path uniqueness")
		return
	}

	oldPath := admin.CustomPath
	admin.CustomPath = newPath
	if err := s.store.UpdateAdmin(r.Context(), admin); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to persist panel_path")
		return
	}
	_ = s.store.SetSetting(r.Context(), "super_admin_panel_path", newPath, false)
	_ = upsertConfigEnvVar("/etc/mixgate/config.env", "MIXGATE_PANEL_PATH", newPath)

	if token, err := s.authMgr.IssueToken(admin); err == nil {
		if oldPath != "" && oldPath != newPath {
			s.authMgr.ClearSessionCookieForRequest(w, r, oldPath)
			s.authMgr.ClearCSRFCookieForRequest(w, r, oldPath)
		}
		s.authMgr.SetSessionCookieForRequest(w, r, token, newPath)
		if csrfTok, cErr := crypto.RandomTokenHex(24); cErr == nil {
			s.authMgr.SetCSRFCookieForRequest(w, r, csrfTok, newPath)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"panel_path": newPath,
	})
}

func upsertConfigEnvVar(filePath, key, value string) error {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}
	lines := strings.Split(string(raw), "\n")
	prefix := key + "="
	replaced := false
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), prefix) {
			lines[i] = prefix + value
			replaced = true
			break
		}
	}
	if !replaced {
		lines = append(lines, prefix+value)
	}
	content := strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n"
	tmp := filePath + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filePath)
}
