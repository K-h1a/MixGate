package api

import (
	"net/http"
	"strconv"
	"strings"

	"mixgate/internal/models"
	"mixgate/internal/subserver"
)

type updateSettingsRequest struct {
	PanelDomain       string  `json:"panel_domain"`
	SubDomain         string  `json:"sub_domain"`
	PanelPort         int     `json:"panel_port"`
	SubPort           int     `json:"sub_port"`
	GlobalDNS         string  `json:"global_dns"`
	PanelEnabled      bool    `json:"panel_enabled"`
	SubTheme          string  `json:"sub_theme"`
	SubBrandTitle     *string `json:"sub_brand_title"`
	SubSupportURL     *string `json:"sub_support_url"`
	SubAnnouncement   *string `json:"sub_announcement"`
	AutoConfigProfile *string `json:"autoconfig_default_profile"`
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	panelDomain := s.store.GetSettingOrDefault(ctx, "panel_domain", s.cfg.PanelDomain)
	subDomain := s.store.GetSettingOrDefault(ctx, "sub_domain", s.cfg.SubDomain)
	panelPortStr := s.store.GetSettingOrDefault(ctx, "panel_port", strconv.Itoa(s.cfg.PanelPort))
	subPortStr := s.store.GetSettingOrDefault(ctx, "sub_port", strconv.Itoa(s.cfg.SubPort))
	globalDNS := s.store.GetSettingOrDefault(ctx, "global_dns", "1.1.1.1, 8.8.8.8")
	panelEnabledStr := s.store.GetSettingOrDefault(ctx, "panel_enabled", "true")
	subTheme := subserver.NormalizeTheme(s.store.GetSettingOrDefault(ctx, "sub_theme", subserver.ThemeCarbonDark))
	subBrand := s.store.GetSettingOrDefault(ctx, "sub_brand_title", "MixGate")
	subSupport := s.store.GetSettingOrDefault(ctx, "sub_support_url", "")
	subAnnouncement := s.store.GetSettingOrDefault(ctx, "sub_announcement", "")
	autoProfile := s.store.GetSettingOrDefault(ctx, "autoconfig_default_profile", "balanced")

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
		PanelDomain:       panelDomain,
		SubDomain:         subDomain,
		EffectiveSubHost:  effectiveHost,
		EffectiveSubURL:   effectiveURL,
		PanelPort:         panelPort,
		SubPort:           subPort,
		GlobalDNS:         globalDNS,
		PanelEnabled:      panelEnabledStr != "false",
		SubTheme:          subTheme,
		SubBrandTitle:     subBrand,
		SubSupportURL:     subSupport,
		SubAnnouncement:   subAnnouncement,
		AutoConfigProfile: autoProfile,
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
	if req.AutoConfigProfile != nil {
		prof := strings.TrimSpace(*req.AutoConfigProfile)
		if prof == "" {
			prof = "balanced"
		}
		updates["autoconfig_default_profile"] = prof
	}

	for key, val := range updates {
		if err := s.store.SetSetting(ctx, key, val, false); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to save settings")
			return
		}
	}

	s.handleGetSettings(w, r)
}

func (s *Server) handleListAuditLogs(w http.ResponseWriter, r *http.Request) {
	limit := 50
	offset := 0
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil {
			limit = v
		}
	}
	if raw := r.URL.Query().Get("offset"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil {
			offset = v
		}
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
