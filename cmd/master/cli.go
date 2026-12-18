package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"mixgate/internal/config"
	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/models"
	"mixgate/internal/pki"
	"mixgate/internal/subserver"
	"mixgate/internal/tlsmgr"
	"mixgate/internal/version"
)

func runCLI(cfg *config.Config, args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("subcommand required")
	}

	switch args[0] {
	case "version":
		_, _ = fmt.Fprintf(stdout, "mixgate-master %s\n", version.Info())
		return nil
	case "init-config":
		return cliInitConfig(cfg, args[1:], stdout)
	case "set-panel-port":
		return cliSetPort(cfg, "panel_port", "sub_port", args[1:], stdout)
	case "set-sub-port":
		return cliSetPort(cfg, "sub_port", "panel_port", args[1:], stdout)
	case "set-panel-domain":
		return cliSetDomain(cfg, "panel_domain", args[1:], stdout)
	case "set-sub-domain":
		return cliSetDomain(cfg, "sub_domain", args[1:], stdout)
	case "issue-ssl":
		return cliIssueSSL(cfg, args[1:], stdout)
	case "reset-admin":
		return cliResetAdmin(cfg, args[1:], stdout)
	case "show-info":
		return cliShowInfo(cfg, stdout)
	case "debug-check":
		return cliDebugCheck(cfg, stdout)
	default:
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func openStoreForCLI(cfg *config.Config) (*database.Store, error) {
	masterKey, err := crypto.LoadOrCreateMasterKey(cfg.MasterKeyHex, cfg.MasterKeyPath)
	if err != nil {
		return nil, fmt.Errorf("load master key: %w", err)
	}
	enc, err := crypto.NewEncryptor(masterKey)
	if err != nil {
		return nil, fmt.Errorf("init encryptor: %w", err)
	}
	store, err := database.Open(cfg.DBPath, enc)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	return store, nil
}

func cliInitConfig(cfg *config.Config, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("init-config", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	panelPortFlag := fs.Int("panel-port", 0, "Panel TCP port (0 for random)")
	subPortFlag := fs.Int("sub-port", 0, "Subscription TCP port (0 for random)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	panelPort := *panelPortFlag
	subPort := *subPortFlag

	if panelPort < 0 || panelPort > 65535 || subPort < 0 || subPort > 65535 {
		return errors.New("ports must be between 0 and 65535")
	}

	var err error
	if panelPort == 0 {
		panelPort, err = config.RandomAvailablePort(subPort)
		if err != nil {
			return err
		}
	}
	if subPort == 0 {
		subPort, err = config.RandomAvailablePort(panelPort)
		if err != nil {
			return err
		}
	}
	if panelPort == subPort {
		return errors.New("panel_port and sub_port must be different")
	}

	store, err := openStoreForCLI(cfg)
	if err != nil {
		return err
	}
	defer store.Close()

	ctx := context.Background()
	if err := store.SetSetting(ctx, "panel_port", strconv.Itoa(panelPort), false); err != nil {
		return err
	}
	if err := store.SetSetting(ctx, "sub_port", strconv.Itoa(subPort), false); err != nil {
		return err
	}

	cfg.PanelPort = panelPort
	cfg.SubPort = subPort

	if err := bootstrapSuperAdmin(ctx, store, cfg, stdout); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(stdout, "PANEL_PORT=%d\nSUB_PORT=%d\n", panelPort, subPort)
	return nil
}

func cliSetPort(cfg *config.Config, targetKey, otherKey string, args []string, stdout io.Writer) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: mixgate-master set-%s <port>", strings.ReplaceAll(targetKey, "_", "-"))
	}
	raw := strings.TrimSpace(args[0])
	port, err := strconv.Atoi(raw)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("invalid port %q: must be 0 (random) or 1-65535", raw)
	}

	store, err := openStoreForCLI(cfg)
	if err != nil {
		return err
	}
	defer store.Close()

	ctx := context.Background()
	otherDefault := cfg.SubPort
	if otherKey == "panel_port" {
		otherDefault = cfg.PanelPort
	}
	otherPort, _ := strconv.Atoi(store.GetSettingOrDefault(ctx, otherKey, strconv.Itoa(otherDefault)))

	if port == 0 {
		port, err = config.RandomAvailablePort(otherPort)
		if err != nil {
			return err
		}
	}
	if port == otherPort {
		return fmt.Errorf("%s (%d) cannot equal %s (%d)", targetKey, port, otherKey, otherPort)
	}

	if err := store.SetSetting(ctx, targetKey, strconv.Itoa(port), false); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "%s=%d\n", strings.ToUpper(targetKey), port)
	return nil
}

func cliSetDomain(cfg *config.Config, key string, args []string, stdout io.Writer) error {
	domain := ""
	if len(args) > 0 {
		domain = strings.ToLower(strings.TrimSpace(args[0]))
	}
	if strings.ContainsAny(domain, " \t\r\n/\\") {
		return fmt.Errorf("invalid domain %q", domain)
	}

	store, err := openStoreForCLI(cfg)
	if err != nil {
		return err
	}
	defer store.Close()

	ctx := context.Background()
	if err := store.SetSetting(ctx, key, domain, false); err != nil {
		return err
	}
	if domain == "" {
		_, _ = fmt.Fprintf(stdout, "%s cleared\n", key)
	} else {
		_, _ = fmt.Fprintf(stdout, "%s=%s\n", key, domain)
	}
	return nil
}

func cliIssueSSL(cfg *config.Config, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("issue-ssl", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	domain := fs.String("domain", "", "Panel domain")
	email := fs.String("email", "", "ACME account email")
	subDomain := fs.String("sub-domain", "", "Optional subscription domain")
	if err := fs.Parse(args); err != nil {
		return err
	}

	store, err := openStoreForCLI(cfg)
	if err != nil {
		return err
	}
	defer store.Close()

	ctx := context.Background()
	targetDomain := strings.TrimSpace(*domain)
	if targetDomain == "" {
		targetDomain = strings.TrimSpace(store.GetSettingOrDefault(ctx, "panel_domain", cfg.PanelDomain))
	}
	if targetDomain == "" {
		return errors.New("domain is required (--domain or saved panel_domain)")
	}
	targetEmail := strings.TrimSpace(*email)
	if targetEmail == "" {
		targetEmail = strings.TrimSpace(store.GetSettingOrDefault(ctx, "ssl_acme_email", ""))
	}
	if targetEmail == "" {
		return errors.New("email is required (--email)")
	}
	targetSub := strings.TrimSpace(*subDomain)
	if targetSub == "" {
		targetSub = strings.TrimSpace(store.GetSettingOrDefault(ctx, "sub_domain", cfg.SubDomain))
	}

	mgr := tlsmgr.New(store, cfg.DataDir)
	if err := mgr.IssueACME(ctx, targetDomain, targetEmail, targetSub); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "SSL certificate issued via ACME for %s\n", targetDomain)
	return nil
}

func findSuperAdmin(ctx context.Context, store *database.Store) (*models.Admin, error) {
	admins, err := store.ListAdmins(ctx)
	if err != nil {
		return nil, err
	}
	for i := range admins {
		if admins[i].Role == models.RoleSuperAdmin {
			return &admins[i], nil
		}
	}
	return nil, errors.New("super-admin account not found")
}

func resolvePanelDisplayURL(ctx context.Context, store *database.Store, cfg *config.Config, customPath string) string {
	useTLS := subserver.TLSEnabled(ctx, store, cfg)
	panelDomain := strings.TrimSpace(store.GetSettingOrDefault(ctx, "panel_domain", cfg.PanelDomain))
	host := panelDomain
	scheme := "http"
	if useTLS && panelDomain != "" {
		scheme = "https"
	}
	if host == "" {
		host = strings.TrimSpace(cfg.PublicIP)
	}
	if host == "" {
		host = "127.0.0.1"
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	if (scheme == "http" && cfg.PanelPort == 80) || (scheme == "https" && cfg.PanelPort == 443) {
		return fmt.Sprintf("%s://%s%s", scheme, host, customPath)
	}
	return fmt.Sprintf("%s://%s:%d%s", scheme, host, cfg.PanelPort, customPath)
}

func cliResetAdmin(cfg *config.Config, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("reset-admin", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	username := fs.String("username", "", "New super-admin username")
	password := fs.String("password", "", "New super-admin password (min 8 chars)")
	reset2FA := fs.Bool("reset-2fa", false, "Disable TOTP 2FA on super-admin")
	clearBans := fs.Bool("clear-bans", false, "Clear login lockout bans")
	if err := fs.Parse(args); err != nil {
		return err
	}

	newUser := strings.TrimSpace(*username)
	newPass := *password
	if newUser == "" && newPass == "" && !*reset2FA && !*clearBans {
		return errors.New("provide at least one of --username, --password, --reset-2fa, or --clear-bans")
	}
	if newUser != "" && (len(newUser) < 3 || len(newUser) > 64) {
		return errors.New("username must be between 3 and 64 characters")
	}
	if newPass != "" && len(newPass) < 8 {
		return errors.New("password must be at least 8 characters")
	}

	store, err := openStoreForCLI(cfg)
	if err != nil {
		return err
	}
	defer store.Close()

	ctx := context.Background()
	applyDBSettingsToConfig(ctx, store, cfg)

	super, err := findSuperAdmin(ctx, store)
	if err != nil {
		return err
	}

	if newUser != "" && newUser != super.Username {
		super.Username = newUser
		if err := store.UpdateAdmin(ctx, super); err != nil {
			return fmt.Errorf("update super-admin username: %w", err)
		}
	}
	if newPass != "" {
		hash, err := crypto.HashPassword(newPass)
		if err != nil {
			return fmt.Errorf("hash password: %w", err)
		}
		if err := store.UpdateAdminPassword(ctx, super.ID, hash); err != nil {
			return fmt.Errorf("update super-admin password: %w", err)
		}
	}
	if *reset2FA {
		if err := store.UpdateAdminTOTP(ctx, super.ID, "", false); err != nil {
			return fmt.Errorf("reset 2fa: %w", err)
		}
	}
	if *clearBans {
		_ = store.SetSetting(ctx, "rate_limit_cleared_at", time.Now().UTC().Format(time.RFC3339), false)
	}

	_ = store.InsertAuditLog(ctx, &super.ID, "cli.reset_admin", "admin", strconv.FormatInt(super.ID, 10), "127.0.0.1", map[string]any{
		"username":         super.Username,
		"password_changed": newPass != "",
		"reset_2fa":        *reset2FA,
		"clear_bans":       *clearBans,
	})

	panelURL := resolvePanelDisplayURL(ctx, store, cfg, super.CustomPath)
	_, _ = fmt.Fprintln(stdout, "Super-admin credentials updated successfully.")
	_, _ = fmt.Fprintf(stdout, "Username    : %s\n", super.Username)
	_, _ = fmt.Fprintf(stdout, "Secret Path : %s\n", super.CustomPath)
	_, _ = fmt.Fprintf(stdout, "Panel URL   : %s\n", panelURL)
	if *reset2FA {
		_, _ = fmt.Fprintln(stdout, "2FA Status  : disabled")
	}
	if *clearBans {
		_, _ = fmt.Fprintln(stdout, "Login Bans  : cleared (restart panel service to flush active memory locks)")
	}
	return nil
}

func cliShowInfo(cfg *config.Config, stdout io.Writer) error {
	store, err := openStoreForCLI(cfg)
	if err != nil {
		return err
	}
	defer store.Close()

	ctx := context.Background()
	applyDBSettingsToConfig(ctx, store, cfg)

	super, err := findSuperAdmin(ctx, store)
	if err != nil {
		return err
	}

	panelURL := resolvePanelDisplayURL(ctx, store, cfg, super.CustomPath)
	subURL := subserver.BaseURL(ctx, store, cfg)
	tlsMode := store.GetSettingOrDefault(ctx, "ssl_mode", "none")

	_, _ = fmt.Fprintf(stdout, "Version     : %s\n", version.Version)
	_, _ = fmt.Fprintf(stdout, "Panel URL   : %s\n", panelURL)
	_, _ = fmt.Fprintf(stdout, "Secret Path : %s\n", super.CustomPath)
	_, _ = fmt.Fprintf(stdout, "Sub URL     : %s\n", subURL)
	_, _ = fmt.Fprintf(stdout, "Panel Port  : %d\n", cfg.PanelPort)
	_, _ = fmt.Fprintf(stdout, "Sub Port    : %d\n", cfg.SubPort)
	_, _ = fmt.Fprintf(stdout, "Control Port: %d\n", cfg.ControlPort)
	_, _ = fmt.Fprintf(stdout, "TLS Mode    : %s\n", tlsMode)
	_, _ = fmt.Fprintf(stdout, "Super Admin : %s\n", super.Username)
	_, _ = fmt.Fprintf(stdout, "2FA Enabled : %v\n", super.TOTPEnabled)
	return nil
}

func cliDebugCheck(cfg *config.Config, stdout io.Writer) error {
	store, err := openStoreForCLI(cfg)
	if err != nil {
		return err
	}
	defer store.Close()

	ctx := context.Background()
	applyDBSettingsToConfig(ctx, store, cfg)

	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "CHECK\tSTATUS\tDETAIL")

	_, _ = fmt.Fprintf(tw, "version\tOK\t%s\n", version.Info())

	var integrity string
	if qErr := store.DB().QueryRowContext(ctx, "PRAGMA integrity_check;").Scan(&integrity); qErr != nil {
		_, _ = fmt.Fprintf(tw, "sqlite_integrity\tFAIL\t%v\n", qErr)
	} else {
		st := "OK"
		if strings.ToLower(integrity) != "ok" {
			st = "FAIL"
		}
		_, _ = fmt.Fprintf(tw, "sqlite_integrity\t%s\t%s\n", st, integrity)
	}

	caCertPEM, _, caErr := store.GetSetting(ctx, pki.SettingCACertPEM)
	if caErr != nil {
		_, _ = fmt.Fprintf(tw, "master_ca\tWARN\tnot initialized yet\n")
	} else {
		block, _ := pem.Decode([]byte(caCertPEM))
		if block == nil {
			_, _ = fmt.Fprintf(tw, "master_ca\tFAIL\tinvalid PEM\n")
		} else if cert, pErr := x509.ParseCertificate(block.Bytes); pErr != nil {
			_, _ = fmt.Fprintf(tw, "master_ca\tFAIL\t%v\n", pErr)
		} else {
			days := int(time.Until(cert.NotAfter).Hours() / 24)
			st := "OK"
			if time.Now().UTC().After(cert.NotAfter) {
				st = "FAIL"
			}
			_, _ = fmt.Fprintf(tw, "master_ca\t%s\tfingerprint=%s expires_in=%dd\n", st, pki.CertFingerprint(cert)[:16], days)
		}
	}

	_, _ = fmt.Fprintf(tw, "panel_port\tOK\t%d (%s)\n", cfg.PanelPort, probeLocalTCPPort(cfg.PanelPort))
	_, _ = fmt.Fprintf(tw, "sub_port\tOK\t%d (%s)\n", cfg.SubPort, probeLocalTCPPort(cfg.SubPort))
	_, _ = fmt.Fprintf(tw, "control_port\tOK\t%d (%s)\n", cfg.ControlPort, probeLocalTCPPort(cfg.ControlPort))

	panelDomain := store.GetSettingOrDefault(ctx, "panel_domain", cfg.PanelDomain)
	subDomain := store.GetSettingOrDefault(ctx, "sub_domain", cfg.SubDomain)
	_, _ = fmt.Fprintf(tw, "domains\tOK\tpanel=%q sub=%q\n", panelDomain, subDomain)

	tlsMgr := tlsmgr.New(store, cfg.DataDir)
	tlsCfg := tlsMgr.LoadConfig(ctx)
	if tlsCfg.Mode == tlsmgr.ModeNone {
		_, _ = fmt.Fprintf(tw, "tls_certificate\tINFO\tmode=none\n")
	} else {
		statuses := tlsMgr.Status(ctx)
		if len(statuses) == 0 {
			_, _ = fmt.Fprintf(tw, "tls_certificate\tWARN\tmode=%s no active cert\n", tlsCfg.Mode)
		}
		for _, cs := range statuses {
			if cs.Error != "" {
				_, _ = fmt.Fprintf(tw, "tls_%s\tFAIL\t%s (%s)\n", cs.Role, cs.Error, cs.Domain)
			} else {
				st := "OK"
				if cs.DaysLeft < 7 {
					st = "WARN"
				}
				_, _ = fmt.Fprintf(tw, "tls_%s\t%s\tdomain=%s days_left=%d issuer=%s\n", cs.Role, st, cs.Domain, cs.DaysLeft, cs.Issuer)
			}
		}
	}

	nodes, nErr := store.ListNodes(ctx)
	if nErr != nil {
		_, _ = fmt.Fprintf(tw, "nodes\tFAIL\t%v\n", nErr)
	} else {
		online := 0
		for _, n := range nodes {
			if n.Status == "online" {
				online++
			}
		}
		_, _ = fmt.Fprintf(tw, "nodes\tOK\ttotal=%d online=%d\n", len(nodes), online)
	}

	tunnels, tErr := store.ListTunnels(ctx, 0)
	if tErr != nil {
		_, _ = fmt.Fprintf(tw, "tunnels\tFAIL\t%v\n", tErr)
	} else {
		active := 0
		for _, t := range tunnels {
			if t.Enabled {
				active++
			}
		}
		_, _ = fmt.Fprintf(tw, "tunnels\tOK\ttotal=%d enabled=%d\n", len(tunnels), active)
	}

	_ = tw.Flush()
	return nil
}

func probeLocalTCPPort(port int) string {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 500*time.Millisecond)
	if err != nil {
		return "not listening"
	}
	_ = conn.Close()
	return "listening"
}

func applyDBSettingsToConfig(ctx context.Context, store *database.Store, cfg *config.Config) {
	if raw := strings.TrimSpace(store.GetSettingOrDefault(ctx, "panel_port", "")); raw != "" {
		if p, err := strconv.Atoi(raw); err == nil && p >= 1 && p <= 65535 {
			cfg.PanelPort = p
		}
	}
	if raw := strings.TrimSpace(store.GetSettingOrDefault(ctx, "sub_port", "")); raw != "" {
		if p, err := strconv.Atoi(raw); err == nil && p >= 1 && p <= 65535 {
			cfg.SubPort = p
		}
	}
	if val, _, err := store.GetSetting(ctx, "panel_domain"); err == nil {
		cfg.PanelDomain = strings.TrimSpace(val)
	}
	if val, _, err := store.GetSetting(ctx, "sub_domain"); err == nil {
		cfg.SubDomain = strings.TrimSpace(val)
	}
}
