package subserver

import (
	"strings"
	"testing"
	"time"

	"mixgate/internal/models"
)

func TestNormalizeThemeLegacyMapping(t *testing.T) {
	cases := map[string]string{
		"liquid-glass":  ThemeLinearDark,
		"aurora-neon":   ThemeSlateEmerald,
		"cyber-grid":    ThemeTerminalMono,
		"minimal-pearl": ThemeSwissLight,
		"obsidian-gold": ThemeObsidianWarm,
		"sunset-wave":   ThemeIOSCard,
		"carbon_dark":   ThemeObsidianWarm,
		"carbon-dark":   ThemeObsidianWarm,
		"emerald_glass": ThemeLinearDark,
		"emerald-glass": ThemeLinearDark,
		"minimal_light": ThemeSwissLight,
		"minimal-light": ThemeSwissLight,
		"  Liquid-Glass ": ThemeLinearDark,
		"":               ThemeLinearDark,
		"unknown":        ThemeLinearDark,
	}
	for in, want := range cases {
		if got := NormalizeTheme(in); got != want {
			t.Fatalf("NormalizeTheme(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIsValidThemeNewKeysOnly(t *testing.T) {
	if len(BuiltinThemes) != 6 {
		t.Fatalf("expected 6 builtin themes, got %d", len(BuiltinThemes))
	}
	for _, key := range BuiltinThemes {
		if !IsValidTheme(key) {
			t.Fatalf("theme %q should be valid", key)
		}
		if NormalizeTheme(key) != key {
			t.Fatalf("theme %q should normalize to itself", key)
		}
	}
	for _, legacy := range []string{"liquid-glass", "cyber-grid", "custom", ""} {
		if IsValidTheme(legacy) {
			t.Fatalf("theme %q should not be valid", legacy)
		}
	}
	if NormalizeTheme("nope") != "linear-dark" {
		t.Fatal("default theme must be linear-dark")
	}
}

func TestBuiltinThemesRender(t *testing.T) {
	expiry := time.Now().UTC().Add(48 * time.Hour)
	client := &models.Client{
		EmailOrName:       "alice",
		SubToken:          "tok123",
		Enabled:           true,
		TrafficLimitBytes: 10 << 30,
		TrafficUsedBytes:  3 << 30,
		MaxDevices:        2,
		ExpiryTime:        &expiry,
	}
	for _, theme := range BuiltinThemes {
		pv := buildPageViewFromData("https://sub.example.com/sub/tok123", client, nil, ViewSettings{Theme: theme})
		html, err := renderBuiltinHTML(pv)
		if err != nil {
			t.Fatalf("%s: render failed: %v", theme, err)
		}
		for _, want := range []string{"data-theme=\"" + theme + "\"", "ring-fill", "mg-countdown", "mg-qr-modal", "V2rayNG", "prefers-reduced-motion"} {
			if !strings.Contains(html, want) {
				t.Fatalf("%s: output missing %q", theme, want)
			}
		}
		for _, bad := range []string{"box-shadow:0 0", "filter:blur", "class=\"orb", "<!--", "aurora-ribbon", "cyber-plane"} {
			if strings.Contains(html, bad) {
				t.Fatalf("%s: output must not contain %q", theme, bad)
			}
		}
	}
}
