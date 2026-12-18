package subserver

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"mixgate/internal/config"
	"mixgate/internal/database"
)

const (
	ThemeCarbonDark   = "carbon_dark"
	ThemeEmeraldGlass = "emerald_glass"
	ThemeMinimalLight = "minimal_light"
)

var validThemes = map[string]bool{
	ThemeCarbonDark:   true,
	ThemeEmeraldGlass: true,
	ThemeMinimalLight: true,
}

func IsValidTheme(theme string) bool {
	return validThemes[theme]
}

func NormalizeTheme(theme string) string {
	t := strings.ToLower(strings.TrimSpace(theme))
	if validThemes[t] {
		return t
	}
	return ThemeCarbonDark
}

type ViewSettings struct {
	Theme        string
	BrandTitle   string
	SupportURL   string
	Announcement string
}

func LoadViewSettings(ctx context.Context, store *database.Store) ViewSettings {
	return ViewSettings{
		Theme:        NormalizeTheme(store.GetSettingOrDefault(ctx, "sub_theme", ThemeCarbonDark)),
		BrandTitle:   strings.TrimSpace(store.GetSettingOrDefault(ctx, "sub_brand_title", "")),
		SupportURL:   strings.TrimSpace(store.GetSettingOrDefault(ctx, "sub_support_url", "")),
		Announcement: strings.TrimSpace(store.GetSettingOrDefault(ctx, "sub_announcement", "")),
	}
}

func ResolveSubHost(subDomain string, panelDomain string, publicIP string) string {
	if s := strings.TrimSpace(subDomain); s != "" {
		return s
	}
	if p := strings.TrimSpace(panelDomain); p != "" {
		return p
	}
	if ip := strings.TrimSpace(publicIP); ip != "" {
		return ip
	}
	return "127.0.0.1"
}

func ResolveSubURL(subDomain string, panelDomain string, publicIP string, subPort int, useTLS bool) string {
	host := ResolveSubHost(subDomain, panelDomain, publicIP)
	scheme := "http"
	if useTLS && (strings.TrimSpace(subDomain) != "" || strings.TrimSpace(panelDomain) != "") {
		scheme = "https"
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	if (scheme == "http" && subPort == 80) || (scheme == "https" && subPort == 443) {
		return fmt.Sprintf("%s://%s", scheme, host)
	}
	return fmt.Sprintf("%s://%s:%d", scheme, host, subPort)
}

func TLSEnabled(ctx context.Context, store *database.Store, cfg *config.Config) bool {
	mode := strings.TrimSpace(store.GetSettingOrDefault(ctx, "ssl_mode", ""))
	if mode == "" && cfg != nil {
		mode = cfg.TLSMode
	}
	return mode != "" && mode != "none"
}

func BaseURL(ctx context.Context, store *database.Store, cfg *config.Config) string {
	subDomain := store.GetSettingOrDefault(ctx, "sub_domain", "")
	panelDomain := store.GetSettingOrDefault(ctx, "panel_domain", "")
	publicIP := ""
	subPort := 2096
	if cfg != nil {
		if subDomain == "" {
			subDomain = cfg.SubDomain
		}
		if panelDomain == "" {
			panelDomain = cfg.PanelDomain
		}
		publicIP = cfg.PublicIP
		subPort = cfg.SubPort
	}
	if raw := store.GetSettingOrDefault(ctx, "sub_port", ""); raw != "" {
		if p, err := strconv.Atoi(raw); err == nil && p > 0 {
			subPort = p
		}
	}
	return ResolveSubURL(subDomain, panelDomain, publicIP, subPort, TLSEnabled(ctx, store, cfg))
}

func SubLink(ctx context.Context, store *database.Store, cfg *config.Config, token string) string {
	return BaseURL(ctx, store, cfg) + "/sub/" + token
}
