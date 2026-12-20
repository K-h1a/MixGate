package nginxmgr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	DefaultSitesAvailable = "/etc/nginx/sites-available/mixgate.conf"
	DefaultSitesEnabled   = "/etc/nginx/sites-enabled/mixgate.conf"
	DefaultLetsEncryptDir = "/etc/letsencrypt/live"
)

var validDomainRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)

type Config struct {
	PanelDomain      string `json:"panel_domain"`
	SubDomain        string `json:"sub_domain"`
	PanelPort        int    `json:"panel_port"`
	SubPort          int    `json:"sub_port"`
	StrictDomainLock bool   `json:"strict_domain_lock"`
	LetsEncryptDir   string `json:"-"`
}

type DNSCheckResult struct {
	Domain      string   `json:"domain"`
	ResolvedIPs []string `json:"resolved_ips"`
	MatchesHost bool     `json:"matches_host"`
	Error       string   `json:"error,omitempty"`
}

type ApplyResult struct {
	Applied       bool            `json:"applied"`
	DryRun        bool            `json:"dry_run"`
	NginxInstalled bool           `json:"nginx_installed"`
	ConfigPath    string          `json:"config_path"`
	ConfigPreview string          `json:"config_preview"`
	PanelDNS      *DNSCheckResult `json:"panel_dns,omitempty"`
	SubDNS        *DNSCheckResult `json:"sub_dns,omitempty"`
	Message       string          `json:"message"`
}

func ValidateDomain(domain string) error {
	d := strings.ToLower(strings.TrimSpace(domain))
	if d == "" {
		return nil
	}
	if len(d) > 253 || !validDomainRe.MatchString(d) {
		return fmt.Errorf("invalid domain name: %q", domain)
	}
	return nil
}

func certPathsForDomain(leDir, domain string) (certPath, keyPath string, exists bool) {
	if domain == "" {
		return "", "", false
	}
	base := leDir
	if base == "" {
		base = DefaultLetsEncryptDir
	}
	certPath = filepath.Join(base, domain, "fullchain.pem")
	keyPath = filepath.Join(base, domain, "privkey.pem")
	if st1, err1 := os.Stat(certPath); err1 == nil && !st1.IsDir() {
		if st2, err2 := os.Stat(keyPath); err2 == nil && !st2.IsDir() {
			return certPath, keyPath, true
		}
	}
	return "", "", false
}

func GenerateNginxConfig(cfg Config) (string, error) {
	panelDomain := strings.ToLower(strings.TrimSpace(cfg.PanelDomain))
	subDomain := strings.ToLower(strings.TrimSpace(cfg.SubDomain))
	if err := ValidateDomain(panelDomain); err != nil {
		return "", err
	}
	if err := ValidateDomain(subDomain); err != nil {
		return "", err
	}
	if panelDomain == "" && subDomain == "" {
		return "", errors.New("at least one of panel_domain or sub_domain is required")
	}
	panelPort := cfg.PanelPort
	if panelPort <= 0 {
		panelPort = 2053
	}
	subPort := cfg.SubPort
	if subPort <= 0 {
		subPort = 2096
	}

	var b strings.Builder

	if cfg.StrictDomainLock {
		b.WriteString("server {\n")
		b.WriteString("    listen 80 default_server;\n")
		b.WriteString("    listen [::]:80 default_server;\n")
		b.WriteString("    server_name _;\n")
		b.WriteString("    return 444;\n")
		b.WriteString("}\n\n")

		b.WriteString("server {\n")
		b.WriteString("    listen 443 ssl default_server;\n")
		b.WriteString("    listen [::]:443 ssl default_server;\n")
		b.WriteString("    server_name _;\n")
		b.WriteString("    ssl_reject_handshake on;\n")
		b.WriteString("    return 444;\n")
		b.WriteString("}\n\n")
	}

	if panelDomain != "" {
		cert, key, hasSSL := certPathsForDomain(cfg.LetsEncryptDir, panelDomain)
		if hasSSL {
			b.WriteString("server {\n")
			b.WriteString("    listen 80;\n")
			b.WriteString("    listen [::]:80;\n")
			b.WriteString(fmt.Sprintf("    server_name %s;\n", panelDomain))
			b.WriteString("    return 301 https://$host$request_uri;\n")
			b.WriteString("}\n\n")

			b.WriteString("server {\n")
			b.WriteString("    listen 443 ssl http2;\n")
			b.WriteString("    listen [::]:443 ssl http2;\n")
			b.WriteString(fmt.Sprintf("    server_name %s;\n", panelDomain))
			b.WriteString(fmt.Sprintf("    ssl_certificate %s;\n", cert))
			b.WriteString(fmt.Sprintf("    ssl_certificate_key %s;\n", key))
			b.WriteString("    ssl_protocols TLSv1.2 TLSv1.3;\n")
		} else {
			b.WriteString("server {\n")
			b.WriteString("    listen 80;\n")
			b.WriteString("    listen [::]:80;\n")
			b.WriteString(fmt.Sprintf("    server_name %s;\n", panelDomain))
		}
		b.WriteString("    client_max_body_size 64m;\n")
		b.WriteString("    location / {\n")
		b.WriteString(fmt.Sprintf("        proxy_pass http://127.0.0.1:%d;\n", panelPort))
		b.WriteString("        proxy_http_version 1.1;\n")
		b.WriteString("        proxy_set_header Upgrade $http_upgrade;\n")
		b.WriteString("        proxy_set_header Connection \"upgrade\";\n")
		b.WriteString("        proxy_set_header Host $host;\n")
		b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
		b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
		b.WriteString("        proxy_set_header X-Forwarded-Proto $scheme;\n")
		b.WriteString("        proxy_read_timeout 600s;\n")
		b.WriteString("    }\n")
		if subDomain != "" && subDomain == panelDomain {
			b.WriteString("    location /sub/ {\n")
			b.WriteString(fmt.Sprintf("        proxy_pass http://127.0.0.1:%d/sub/;\n", subPort))
			b.WriteString("        proxy_http_version 1.1;\n")
			b.WriteString("        proxy_set_header Host $host;\n")
			b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
			b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
			b.WriteString("        proxy_set_header X-Forwarded-Proto $scheme;\n")
			b.WriteString("    }\n")
		}
		b.WriteString("}\n\n")
	}

	if subDomain != "" && subDomain != panelDomain {
		cert, key, hasSSL := certPathsForDomain(cfg.LetsEncryptDir, subDomain)
		if hasSSL {
			b.WriteString("server {\n")
			b.WriteString("    listen 80;\n")
			b.WriteString("    listen [::]:80;\n")
			b.WriteString(fmt.Sprintf("    server_name %s;\n", subDomain))
			b.WriteString("    return 301 https://$host$request_uri;\n")
			b.WriteString("}\n\n")

			b.WriteString("server {\n")
			b.WriteString("    listen 443 ssl http2;\n")
			b.WriteString("    listen [::]:443 ssl http2;\n")
			b.WriteString(fmt.Sprintf("    server_name %s;\n", subDomain))
			b.WriteString(fmt.Sprintf("    ssl_certificate %s;\n", cert))
			b.WriteString(fmt.Sprintf("    ssl_certificate_key %s;\n", key))
			b.WriteString("    ssl_protocols TLSv1.2 TLSv1.3;\n")
		} else {
			b.WriteString("server {\n")
			b.WriteString("    listen 80;\n")
			b.WriteString("    listen [::]:80;\n")
			b.WriteString(fmt.Sprintf("    server_name %s;\n", subDomain))
		}
		b.WriteString("    location /sub/ {\n")
		b.WriteString(fmt.Sprintf("        proxy_pass http://127.0.0.1:%d/sub/;\n", subPort))
		b.WriteString("        proxy_http_version 1.1;\n")
		b.WriteString("        proxy_set_header Host $host;\n")
		b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
		b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
		b.WriteString("        proxy_set_header X-Forwarded-Proto $scheme;\n")
		b.WriteString("    }\n")
		b.WriteString("    location / {\n")
		b.WriteString("        return 404;\n")
		b.WriteString("    }\n")
		b.WriteString("}\n")
	}

	return strings.TrimSpace(b.String()) + "\n", nil
}

func VerifyDomainDNS(ctx context.Context, domain, expectedIP string) DNSCheckResult {
	d := strings.ToLower(strings.TrimSpace(domain))
	res := DNSCheckResult{Domain: d}
	if d == "" {
		return res
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(lookupCtx, d)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	expected := strings.TrimSpace(expectedIP)
	for _, a := range addrs {
		ipStr := a.IP.String()
		res.ResolvedIPs = append(res.ResolvedIPs, ipStr)
		if expected == "" || ipStr == expected {
			res.MatchesHost = true
		}
	}
	return res
}

func ApplyNginxConfig(ctx context.Context, cfg Config, expectedIP string, dryRun bool) (ApplyResult, error) {
	confText, err := GenerateNginxConfig(cfg)
	if err != nil {
		return ApplyResult{}, err
	}
	_, lookErr := exec.LookPath("nginx")
	res := ApplyResult{
		DryRun:         dryRun,
		NginxInstalled: lookErr == nil,
		ConfigPath:     DefaultSitesAvailable,
		ConfigPreview:  confText,
	}
	if strings.TrimSpace(cfg.PanelDomain) != "" {
		chk := VerifyDomainDNS(ctx, cfg.PanelDomain, expectedIP)
		res.PanelDNS = &chk
	}
	if strings.TrimSpace(cfg.SubDomain) != "" {
		chk := VerifyDomainDNS(ctx, cfg.SubDomain, expectedIP)
		res.SubDNS = &chk
	}
	if dryRun {
		res.Message = "dry-run completed; nginx configuration generated"
		return res, nil
	}
	if !res.NginxInstalled {
		return res, errors.New("nginx is not installed on this server; install nginx via apt/dnf or mix CLI")
	}

	if err := os.MkdirAll(filepath.Dir(DefaultSitesAvailable), 0o755); err != nil {
		return res, fmt.Errorf("create sites-available dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(DefaultSitesEnabled), 0o755); err != nil {
		return res, fmt.Errorf("create sites-enabled dir: %w", err)
	}

	if err := os.WriteFile(DefaultSitesAvailable, []byte(confText), 0o644); err != nil {
		return res, fmt.Errorf("write nginx config: %w", err)
	}
	_ = os.Remove(DefaultSitesEnabled)
	if err := os.Symlink(DefaultSitesAvailable, DefaultSitesEnabled); err != nil {
		return res, fmt.Errorf("enable nginx site symlink: %w", err)
	}

	testCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(testCtx, "nginx", "-t").CombinedOutput(); err != nil {
		_ = os.Remove(DefaultSitesEnabled)
		return res, fmt.Errorf("nginx -t failed: %s", strings.TrimSpace(string(out)))
	}

	reloadCtx, rCancel := context.WithTimeout(ctx, 10*time.Second)
	defer rCancel()
	if err := exec.CommandContext(reloadCtx, "systemctl", "reload", "nginx").Run(); err != nil {
		if out, err2 := exec.CommandContext(reloadCtx, "nginx", "-s", "reload").CombinedOutput(); err2 != nil {
			return res, fmt.Errorf("nginx reload failed: %s", strings.TrimSpace(string(out)))
		}
	}

	res.Applied = true
	res.Message = "nginx reverse proxy configured and reloaded successfully"
	return res, nil
}
