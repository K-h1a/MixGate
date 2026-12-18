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
	ThemeLiquidGlass  = "liquid-glass"
	ThemeAuroraNeon   = "aurora-neon"
	ThemeCyberGrid    = "cyber-grid"
	ThemeMinimalPearl = "minimal-pearl"
	ThemeObsidianGold = "obsidian-gold"
	ThemeSunsetWave   = "sunset-wave"

	ThemeCarbonDark   = ThemeObsidianGold
	ThemeEmeraldGlass = ThemeLiquidGlass
	ThemeMinimalLight = ThemeMinimalPearl

	SettingCustomTemplateEnabled = "sub_custom_template_enabled"
	SettingCustomTemplateHTML    = "sub_custom_template_html"
)

var BuiltinThemes = []string{
	ThemeLiquidGlass,
	ThemeAuroraNeon,
	ThemeCyberGrid,
	ThemeMinimalPearl,
	ThemeObsidianGold,
	ThemeSunsetWave,
}

var validThemes = map[string]bool{
	ThemeLiquidGlass:  true,
	ThemeAuroraNeon:   true,
	ThemeCyberGrid:    true,
	ThemeMinimalPearl: true,
	ThemeObsidianGold: true,
	ThemeSunsetWave:   true,
}

func IsValidTheme(theme string) bool {
	return validThemes[strings.ToLower(strings.TrimSpace(theme))]
}

func NormalizeTheme(theme string) string {
	t := strings.ToLower(strings.TrimSpace(theme))
	switch t {
	case "carbon_dark", "carbon-dark":
		return ThemeObsidianGold
	case "emerald_glass", "emerald-glass":
		return ThemeLiquidGlass
	case "minimal_light", "minimal-light":
		return ThemeMinimalPearl
	}
	if validThemes[t] {
		return t
	}
	return ThemeLiquidGlass
}

type ViewSettings struct {
	Theme                 string
	BrandTitle            string
	SupportURL            string
	Announcement          string
	CustomTemplateEnabled bool
	CustomTemplateHTML    string
}

func LoadViewSettings(ctx context.Context, store *database.Store) ViewSettings {
	customEnabled := strings.EqualFold(strings.TrimSpace(store.GetSettingOrDefault(ctx, SettingCustomTemplateEnabled, "false")), "true")
	customHTML := store.GetSettingOrDefault(ctx, SettingCustomTemplateHTML, "")
	return ViewSettings{
		Theme:                 NormalizeTheme(store.GetSettingOrDefault(ctx, "sub_theme", ThemeLiquidGlass)),
		BrandTitle:            strings.TrimSpace(store.GetSettingOrDefault(ctx, "sub_brand_title", "")),
		SupportURL:            strings.TrimSpace(store.GetSettingOrDefault(ctx, "sub_support_url", "")),
		Announcement:          strings.TrimSpace(store.GetSettingOrDefault(ctx, "sub_announcement", "")),
		CustomTemplateEnabled: customEnabled && strings.TrimSpace(customHTML) != "",
		CustomTemplateHTML:    customHTML,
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
