package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestShowInfoSchemeAndNoSecrets(t *testing.T) {
	cfg := testCLIConfig(t)

	var out bytes.Buffer
	if err := runCLI(cfg, []string{"init-config", "--panel-port", "28053", "--sub-port", "28096"}, &out); err != nil {
		t.Fatalf("init-config failed: %v", err)
	}

	out.Reset()
	if err := runCLI(cfg, []string{"show-info"}, &out); err != nil {
		t.Fatalf("show-info http failed: %v", err)
	}
	httpOut := out.String()
	if !strings.Contains(httpOut, "http://198.51.100.5:28053/") {
		t.Fatalf("expected http scheme URL in show-info:\n%s", httpOut)
	}
	if !strings.Contains(httpOut, "Service Status") || !strings.Contains(httpOut, "SSL Status") {
		t.Fatalf("expected Service Status and SSL Status in show-info:\n%s", httpOut)
	}
	if strings.Contains(httpOut, "$argon2id$") {
		t.Fatalf("show-info leaked password hash")
	}

	store, err := openStoreForCLI(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	ctx := context.Background()
	_ = store.SetSetting(ctx, "panel_domain", "panel.mixgate.test", false)
	_ = store.SetSetting(ctx, "ssl_mode", "acme", false)
	_ = store.Close()

	out.Reset()
	if err := runCLI(cfg, []string{"show-info"}, &out); err != nil {
		t.Fatalf("show-info https failed: %v", err)
	}
	httpsOut := out.String()
	if !strings.Contains(httpsOut, "https://panel.mixgate.test:28053/") {
		t.Fatalf("expected https scheme URL when TLS enabled:\n%s", httpsOut)
	}
	if !strings.Contains(httpsOut, "SSL Status    : acme") {
		t.Fatalf("expected acme SSL status in show-info:\n%s", httpsOut)
	}
}
