package nginxmgr

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateNginxConfigWithStrictDomainLockAndSSL(t *testing.T) {
	leDir := t.TempDir()
	panelDir := filepath.Join(leDir, "panel.example.com")
	if err := os.MkdirAll(panelDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	_ = os.WriteFile(filepath.Join(panelDir, "fullchain.pem"), []byte("cert"), 0o644)
	_ = os.WriteFile(filepath.Join(panelDir, "privkey.pem"), []byte("key"), 0o600)

	conf, err := GenerateNginxConfig(Config{
		PanelDomain:      "panel.example.com",
		SubDomain:        "sub.example.com",
		PanelPort:        2053,
		SubPort:          2096,
		StrictDomainLock: true,
		LetsEncryptDir:   leDir,
	})
	if err != nil {
		t.Fatalf("GenerateNginxConfig failed: %v", err)
	}

	for _, want := range []string{
		"listen 80 default_server;",
		"listen 443 ssl default_server;",
		"server_name _;",
		"return 444;",
		"server_name panel.example.com;",
		"proxy_pass http://127.0.0.1:2053;",
		"ssl_certificate " + filepath.Join(panelDir, "fullchain.pem") + ";",
		"server_name sub.example.com;",
		"location /sub/ {",
		"proxy_pass http://127.0.0.1:2096/sub/;",
		"return 404;",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("generated nginx config missing %q:\n%s", want, conf)
		}
	}

	if _, err := GenerateNginxConfig(Config{PanelDomain: "bad domain; {}"}); err == nil {
		t.Fatal("expected invalid domain to be rejected")
	}
}

func TestGenerateNginxConfigWithManagedCertsAndACMEWebroot(t *testing.T) {
	certsDir := t.TempDir()
	panelDir := filepath.Join(certsDir, "panel.mixgate.io")
	if err := os.MkdirAll(panelDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	_ = os.WriteFile(filepath.Join(panelDir, "fullchain.pem"), []byte("cert"), 0o644)
	_ = os.WriteFile(filepath.Join(panelDir, "privkey.pem"), []byte("key"), 0o600)

	conf, err := GenerateNginxConfig(Config{
		PanelDomain:      "panel.mixgate.io",
		PanelPort:        2053,
		StrictDomainLock: true,
		CertsDir:         certsDir,
		ACMEWebroot:      "/var/www/mixgate-acme",
	})
	if err != nil {
		t.Fatalf("GenerateNginxConfig failed: %v", err)
	}
	for _, want := range []string{
		"listen 80 default_server;",
		"return 444;",
		"location /.well-known/acme-challenge/ {",
		"root /var/www/mixgate-acme;",
		"return 301 https://$host$request_uri;",
		"listen 443 ssl http2;",
		"ssl_certificate " + filepath.Join(panelDir, "fullchain.pem") + ";",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("expected %q in config:\n%s", want, conf)
		}
	}

	chalConf, err := GenerateACMEChallengeConfig([]string{"panel.mixgate.io", "sub.mixgate.io"}, "/var/www/mixgate-acme")
	if err != nil {
		t.Fatalf("GenerateACMEChallengeConfig failed: %v", err)
	}
	if !strings.Contains(chalConf, "server_name panel.mixgate.io sub.mixgate.io;") || !strings.Contains(chalConf, "root /var/www/mixgate-acme;") {
		t.Fatalf("unexpected challenge config:\n%s", chalConf)
	}
}
