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
	"runtime"
	"strings"
	"time"
)

const (
	DefaultSitesAvailable  = "/etc/nginx/sites-available/mixgate.conf"
	DefaultSitesEnabled    = "/etc/nginx/sites-enabled/mixgate.conf"
	DefaultLetsEncryptDir  = "/etc/letsencrypt/live"
	DefaultMixGateCertsDir = "/var/lib/mixgate/certs"
	DefaultACMEWebroot     = "/var/www/mixgate-acme"
)

var validDomainRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)

type Config struct {
	PanelDomain      string `json:"panel_domain"`
	SubDomain        string `json:"sub_domain"`
	PanelPort        int    `json:"panel_port"`
	SubPort          int    `json:"sub_port"`
	StrictDomainLock bool   `json:"strict_domain_lock"`
	CertsDir         string `json:"-"`
	LetsEncryptDir   string `json:"-"`
	ACMEWebroot      string `json:"-"`
}

type DNSCheckResult struct {
	Domain      string   `json:"domain"`
	ResolvedIPs []string `json:"resolved_ips"`
	MatchesHost bool     `json:"matches_host"`
	Error       string   `json:"error,omitempty"`
}

type ApplyResult struct {
	Applied        bool            `json:"applied"`
	DryRun         bool            `json:"dry_run"`
	NginxInstalled bool            `json:"nginx_installed"`
	InstalledNginx bool            `json:"installed_nginx,omitempty"`
	ConfigPath     string          `json:"config_path"`
	ConfigPreview  string          `json:"config_preview"`
	PanelDNS       *DNSCheckResult `json:"panel_dns,omitempty"`
	SubDNS         *DNSCheckResult `json:"sub_dns,omitempty"`
	Message        string          `json:"message"`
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

func certPathsForDomain(certsDir, leDir, domain string) (certPath, keyPath string, exists bool) {
	if domain == "" {
		return "", "", false
	}
	candidates := make([]string, 0, 2)
	if strings.TrimSpace(certsDir) != "" {
		candidates = append(candidates, strings.TrimSpace(certsDir))
	} else {
		candidates = append(candidates, DefaultMixGateCertsDir)
	}
	if strings.TrimSpace(leDir) != "" {
		candidates = append(candidates, strings.TrimSpace(leDir))
	} else {
		candidates = append(candidates, DefaultLetsEncryptDir)
	}
	for _, base := range candidates {
		cPath := filepath.Join(base, domain, "fullchain.pem")
		kPath := filepath.Join(base, domain, "privkey.pem")
		if st1, err1 := os.Stat(cPath); err1 == nil && !st1.IsDir() {
			if st2, err2 := os.Stat(kPath); err2 == nil && !st2.IsDir() {
				return cPath, kPath, true
			}
		}
	}
	return "", "", false
}

func resolveACMEWebroot(raw string) string {
	w := strings.TrimSpace(raw)
	if w == "" {
		return DefaultACMEWebroot
	}
	return w
}

func GenerateACMEChallengeConfig(domains []string, webroot string) (string, error) {
	clean := make([]string, 0, len(domains))
	seen := make(map[string]bool)
	for _, raw := range domains {
		d := strings.ToLower(strings.TrimSpace(raw))
		if d == "" || seen[d] {
			continue
		}
		if err := ValidateDomain(d); err != nil {
			return "", err
		}
		seen[d] = true
		clean = append(clean, d)
	}
	if len(clean) == 0 {
		return "", errors.New("at least one valid domain is required")
	}
	root := resolveACMEWebroot(webroot)
	var b strings.Builder
	b.WriteString("server {\n")
	b.WriteString("    listen 80;\n")
	b.WriteString("    listen [::]:80;\n")
	b.WriteString(fmt.Sprintf("    server_name %s;\n", strings.Join(clean, " ")))
	b.WriteString("    location /.well-known/acme-challenge/ {\n")
	b.WriteString(fmt.Sprintf("        root %s;\n", root))
	b.WriteString("        default_type text/plain;\n")
	b.WriteString("    }\n")
	b.WriteString("    location / {\n")
	b.WriteString("        return 404;\n")
	b.WriteString("    }\n")
	b.WriteString("}\n")
	return b.String(), nil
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
	acmeRoot := resolveACMEWebroot(cfg.ACMEWebroot)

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
		cert, key, hasSSL := certPathsForDomain(cfg.CertsDir, cfg.LetsEncryptDir, panelDomain)
		if hasSSL {
			b.WriteString("server {\n")
			b.WriteString("    listen 80;\n")
			b.WriteString("    listen [::]:80;\n")
			b.WriteString(fmt.Sprintf("    server_name %s;\n", panelDomain))
			b.WriteString("    location /.well-known/acme-challenge/ {\n")
			b.WriteString(fmt.Sprintf("        root %s;\n", acmeRoot))
			b.WriteString("        default_type text/plain;\n")
			b.WriteString("    }\n")
			b.WriteString("    location / {\n")
			b.WriteString("        return 301 https://$host$request_uri;\n")
			b.WriteString("    }\n")
			b.WriteString("}\n\n")

			b.WriteString("server {\n")
			b.WriteString("    listen 443 ssl http2;\n")
			b.WriteString("    listen [::]:443 ssl http2;\n")
			b.WriteString(fmt.Sprintf("    server_name %s;\n", panelDomain))
			b.WriteString(fmt.Sprintf("    ssl_certificate %s;\n", cert))
			b.WriteString(fmt.Sprintf("    ssl_certificate_key %s;\n", key))
			b.WriteString("    ssl_protocols TLSv1.2 TLSv1.3;\n")
			b.WriteString("    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;\n")
			b.WriteString("    ssl_prefer_server_ciphers off;\n")
		} else {
			b.WriteString("server {\n")
			b.WriteString("    listen 80;\n")
			b.WriteString("    listen [::]:80;\n")
			b.WriteString(fmt.Sprintf("    server_name %s;\n", panelDomain))
			b.WriteString("    location /.well-known/acme-challenge/ {\n")
			b.WriteString(fmt.Sprintf("        root %s;\n", acmeRoot))
			b.WriteString("        default_type text/plain;\n")
			b.WriteString("    }\n")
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
		cert, key, hasSSL := certPathsForDomain(cfg.CertsDir, cfg.LetsEncryptDir, subDomain)
		if hasSSL {
			b.WriteString("server {\n")
			b.WriteString("    listen 80;\n")
			b.WriteString("    listen [::]:80;\n")
			b.WriteString(fmt.Sprintf("    server_name %s;\n", subDomain))
			b.WriteString("    location /.well-known/acme-challenge/ {\n")
			b.WriteString(fmt.Sprintf("        root %s;\n", acmeRoot))
			b.WriteString("        default_type text/plain;\n")
			b.WriteString("    }\n")
			b.WriteString("    location / {\n")
			b.WriteString("        return 301 https://$host$request_uri;\n")
			b.WriteString("    }\n")
			b.WriteString("}\n\n")

			b.WriteString("server {\n")
			b.WriteString("    listen 443 ssl http2;\n")
			b.WriteString("    listen [::]:443 ssl http2;\n")
			b.WriteString(fmt.Sprintf("    server_name %s;\n", subDomain))
			b.WriteString(fmt.Sprintf("    ssl_certificate %s;\n", cert))
			b.WriteString(fmt.Sprintf("    ssl_certificate_key %s;\n", key))
			b.WriteString("    ssl_protocols TLSv1.2 TLSv1.3;\n")
			b.WriteString("    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;\n")
			b.WriteString("    ssl_prefer_server_ciphers off;\n")
		} else {
			b.WriteString("server {\n")
			b.WriteString("    listen 80;\n")
			b.WriteString("    listen [::]:80;\n")
			b.WriteString(fmt.Sprintf("    server_name %s;\n", subDomain))
			b.WriteString("    location /.well-known/acme-challenge/ {\n")
			b.WriteString(fmt.Sprintf("        root %s;\n", acmeRoot))
			b.WriteString("        default_type text/plain;\n")
			b.WriteString("    }\n")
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

func EnsureNginxInstalled(ctx context.Context) (bool, error) {
	if _, err := exec.LookPath("nginx"); err == nil {
		return false, nil
	}
	if runtime.GOOS != "linux" {
		return false, errors.New("automatic nginx installation is only supported on Linux")
	}

	installCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()

	switch {
	case hasBinary("apt-get"):
		upd := exec.CommandContext(installCtx, "apt-get", "update", "-qq")
		upd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		if out, err := upd.CombinedOutput(); err != nil {
			return false, fmt.Errorf("apt-get update failed: %s", strings.TrimSpace(string(out)))
		}
		inst := exec.CommandContext(installCtx, "apt-get", "install", "-y", "-qq", "nginx")
		inst.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		if out, err := inst.CombinedOutput(); err != nil {
			return false, fmt.Errorf("apt-get install nginx failed: %s", strings.TrimSpace(string(out)))
		}
	case hasBinary("dnf"):
		inst := exec.CommandContext(installCtx, "dnf", "install", "-y", "-q", "nginx")
		if out, err := inst.CombinedOutput(); err != nil {
			return false, fmt.Errorf("dnf install nginx failed: %s", strings.TrimSpace(string(out)))
		}
	case hasBinary("yum"):
		inst := exec.CommandContext(installCtx, "yum", "install", "-y", "-q", "nginx")
		if out, err := inst.CombinedOutput(); err != nil {
			return false, fmt.Errorf("yum install nginx failed: %s", strings.TrimSpace(string(out)))
		}
	case hasBinary("apk"):
		inst := exec.CommandContext(installCtx, "apk", "add", "--no-cache", "nginx")
		if out, err := inst.CombinedOutput(); err != nil {
			return false, fmt.Errorf("apk add nginx failed: %s", strings.TrimSpace(string(out)))
		}
	default:
		return false, errors.New("no supported package manager (apt-get, dnf, yum, apk) found to install nginx")
	}

	if _, err := exec.LookPath("nginx"); err != nil {
		return false, errors.New("nginx installation completed but nginx binary was not found in PATH")
	}

	enableCtx, eCancel := context.WithTimeout(ctx, 15*time.Second)
	defer eCancel()
	if hasBinary("systemctl") {
		_ = exec.CommandContext(enableCtx, "systemctl", "enable", "nginx").Run()
		_ = exec.CommandContext(enableCtx, "systemctl", "start", "nginx").Run()
	}

	return true, nil
}

func hasBinary(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func writeAndReloadNginx(ctx context.Context, confText string, removeDefault bool) error {
	if err := os.MkdirAll(filepath.Dir(DefaultSitesAvailable), 0o755); err != nil {
		return fmt.Errorf("create sites-available dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(DefaultSitesEnabled), 0o755); err != nil {
		return fmt.Errorf("create sites-enabled dir: %w", err)
	}
	if err := os.MkdirAll(DefaultACMEWebroot, 0o755); err != nil {
		return fmt.Errorf("create acme webroot dir: %w", err)
	}

	if removeDefault {
		_ = os.Remove("/etc/nginx/sites-enabled/default")
	}

	if err := os.WriteFile(DefaultSitesAvailable, []byte(confText), 0o644); err != nil {
		return fmt.Errorf("write nginx config: %w", err)
	}
	_ = os.Remove(DefaultSitesEnabled)
	if err := os.Symlink(DefaultSitesAvailable, DefaultSitesEnabled); err != nil {
		return fmt.Errorf("enable nginx site symlink: %w", err)
	}

	testCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(testCtx, "nginx", "-t").CombinedOutput(); err != nil {
		_ = os.Remove(DefaultSitesEnabled)
		return fmt.Errorf("nginx -t failed: %s", strings.TrimSpace(string(out)))
	}

	reloadCtx, rCancel := context.WithTimeout(ctx, 15*time.Second)
	defer rCancel()
	if hasBinary("systemctl") {
		_ = exec.CommandContext(reloadCtx, "systemctl", "enable", "nginx").Run()
		if exec.CommandContext(reloadCtx, "systemctl", "is-active", "--quiet", "nginx").Run() == nil {
			if err := exec.CommandContext(reloadCtx, "systemctl", "reload", "nginx").Run(); err == nil {
				return nil
			}
		}
		if err := exec.CommandContext(reloadCtx, "systemctl", "restart", "nginx").Run(); err == nil {
			return nil
		}
		if err := exec.CommandContext(reloadCtx, "systemctl", "start", "nginx").Run(); err == nil {
			return nil
		}
	}
	if out, err := exec.CommandContext(reloadCtx, "nginx", "-s", "reload").CombinedOutput(); err != nil {
		if out2, err2 := exec.CommandContext(reloadCtx, "nginx").CombinedOutput(); err2 != nil {
			return fmt.Errorf("nginx reload failed: %s (%s)", strings.TrimSpace(string(out)), strings.TrimSpace(string(out2)))
		}
	}
	return nil
}

func IsNginxHTTPProxyActive() bool {
	raw, err := os.ReadFile(DefaultSitesEnabled)
	if err != nil {
		return false
	}
	text := string(raw)
	return strings.Contains(text, "proxy_pass http://127.0.0.1:")
}

func HasActiveHTTPSForDomain(domain string) bool {
	d := strings.ToLower(strings.TrimSpace(domain))
	if d == "" {
		return false
	}
	raw, err := os.ReadFile(DefaultSitesEnabled)
	if err != nil {
		return false
	}
	text := strings.ToLower(string(raw))
	return strings.Contains(text, "listen 443 ssl") && strings.Contains(text, "server_name "+d+";")
}

func ApplyACMEChallengeConfig(ctx context.Context, domains []string, webroot string) (bool, error) {
	installedNow, err := EnsureNginxInstalled(ctx)
	if err != nil {
		return false, err
	}
	root := resolveACMEWebroot(webroot)
	if err := os.MkdirAll(filepath.Join(root, ".well-known", "acme-challenge"), 0o755); err != nil {
		return installedNow, fmt.Errorf("create acme challenge dir: %w", err)
	}
	confText, err := GenerateACMEChallengeConfig(domains, root)
	if err != nil {
		return installedNow, err
	}
	if err := writeAndReloadNginx(ctx, confText, true); err != nil {
		return installedNow, err
	}
	return installedNow, nil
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
		installedNow, instErr := EnsureNginxInstalled(ctx)
		if instErr != nil {
			return res, fmt.Errorf("automatic nginx installation failed: %w", instErr)
		}
		res.NginxInstalled = true
		res.InstalledNginx = installedNow
	}

	if err := writeAndReloadNginx(ctx, confText, cfg.StrictDomainLock); err != nil {
		return res, err
	}

	res.Applied = true
	if res.InstalledNginx {
		res.Message = "nginx automatically installed, reverse proxy configured and reloaded successfully"
	} else {
		res.Message = "nginx reverse proxy configured and reloaded successfully"
	}
	return res, nil
}
