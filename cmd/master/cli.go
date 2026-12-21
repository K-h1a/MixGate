package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/google/uuid"

	"mixgate/internal/backup"
	"mixgate/internal/config"
	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/models"
	"mixgate/internal/nginxmgr"
	"mixgate/internal/nodeagent"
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
	case "migrate-db":
		return cliMigrateDB(cfg, args[1:], stdout)
	case "enroll-local-node":
		return cliEnrollLocalNode(cfg, args[1:], stdout)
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
	store, err := database.OpenWithConfig(database.OpenConfig{
		Type: cfg.DBType,
		DSN:  cfg.DBDSN,
		Path: cfg.DBPath,
	}, enc)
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
	nginxHTTPS := nginxmgr.HasActiveHTTPSForDomain(panelDomain)
	host := panelDomain
	scheme := "http"
	port := cfg.PanelPort
	if nginxHTTPS {
		scheme = "https"
		port = 443
	} else if useTLS {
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
	if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		return fmt.Sprintf("%s://%s%s", scheme, host, customPath)
	}
	return fmt.Sprintf("%s://%s:%d%s", scheme, host, port, customPath)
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
	serviceStatus := "stopped"
	if probeLocalTCPPort(cfg.PanelPort) == "listening" {
		serviceStatus = "running"
	}
	sslSummary := tlsMode
	if tlsMode != "none" {
		tlsMgr := tlsmgr.New(store, cfg.DataDir)
		statuses := tlsMgr.Status(ctx)
		if len(statuses) > 0 {
			st := statuses[0]
			if st.Active {
				sslSummary = fmt.Sprintf("%s (active, %d days left, issuer=%s)", tlsMode, st.DaysLeft, st.Issuer)
			} else if st.Error != "" {
				sslSummary = fmt.Sprintf("%s (error: %s)", tlsMode, st.Error)
			} else {
				sslSummary = fmt.Sprintf("%s (inactive)", tlsMode)
			}
		}
	}

	_, _ = fmt.Fprintf(stdout, "Version       : %s\n", version.Version)
	_, _ = fmt.Fprintf(stdout, "Panel URL     : %s\n", panelURL)
	_, _ = fmt.Fprintf(stdout, "Secret Path   : %s\n", super.CustomPath)
	_, _ = fmt.Fprintf(stdout, "Sub URL       : %s\n", subURL)
	_, _ = fmt.Fprintf(stdout, "Super Admin   : %s\n", super.Username)
	_, _ = fmt.Fprintf(stdout, "2FA Enabled   : %v\n", super.TOTPEnabled)
	_, _ = fmt.Fprintf(stdout, "Panel Port    : %d\n", cfg.PanelPort)
	_, _ = fmt.Fprintf(stdout, "Sub Port      : %d\n", cfg.SubPort)
	_, _ = fmt.Fprintf(stdout, "Control Port  : %d\n", cfg.ControlPort)
	_, _ = fmt.Fprintf(stdout, "DB Engine     : %s\n", store.Engine())
	_, _ = fmt.Fprintf(stdout, "Service Status: %s\n", serviceStatus)
	_, _ = fmt.Fprintf(stdout, "SSL Status    : %s\n", sslSummary)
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

	if store.Engine() == database.EnginePostgres {
		var one int
		if qErr := store.DB().QueryRowContext(ctx, "SELECT 1").Scan(&one); qErr != nil {
			_, _ = fmt.Fprintf(tw, "postgres_health\tFAIL\t%v\n", qErr)
		} else {
			_, _ = fmt.Fprintf(tw, "postgres_health\tOK\tconnected\n")
		}
	} else {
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

func cliMigrateDB(cfg *config.Config, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("migrate-db", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fromType := fs.String("from-type", cfg.DBType, "Source database engine (sqlite|postgres)")
	fromDSN := fs.String("from-dsn", cfg.DBDSN, "Source database DSN or SQLite file path")
	toType := fs.String("to-type", "", "Target database engine (sqlite|postgres)")
	toDSN := fs.String("to-dsn", "", "Target database DSN or SQLite file path")
	configEnv := fs.String("config-env", cfg.ConfigEnvPath, "Path to config.env file to update")
	skipConfigWrite := fs.Bool("no-config-update", false, "Skip updating active config files")
	if err := fs.Parse(args); err != nil {
		return err
	}

	srcEngine := database.NormalizeEngine(*fromType)
	dstEngine := database.NormalizeEngine(*toType)
	srcDSN := strings.TrimSpace(*fromDSN)
	dstDSN := strings.TrimSpace(*toDSN)

	if strings.TrimSpace(*toType) == "" || dstDSN == "" {
		return errors.New("usage: mixgate-master migrate-db --from-type <sqlite|postgres> --from-dsn <dsn> --to-type <sqlite|postgres> --to-dsn <dsn>")
	}
	if srcEngine == database.EngineSQLite && srcDSN == "" {
		srcDSN = cfg.DBPath
	}
	if srcEngine == dstEngine && srcDSN == dstDSN {
		return errors.New("source and target database are identical")
	}

	masterKey, err := crypto.LoadOrCreateMasterKey(cfg.MasterKeyHex, cfg.MasterKeyPath)
	if err != nil {
		return fmt.Errorf("load master key: %w", err)
	}
	enc, err := crypto.NewEncryptor(masterKey)
	if err != nil {
		return fmt.Errorf("init encryptor: %w", err)
	}

	srcStore, err := database.OpenWithConfig(database.OpenConfig{
		Type: srcEngine,
		DSN:  srcDSN,
		Path: srcDSN,
	}, enc)
	if err != nil {
		return fmt.Errorf("open source %s database: %w", srcEngine, err)
	}
	defer srcStore.Close()

	ctx := context.Background()
	backupDir := filepath.Join(cfg.DataDir, "backups")
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return fmt.Errorf("create backup directory: %w", err)
	}
	passphrase := srcStore.GetSettingOrDefault(ctx, "backup_passphrase", "")
	bakRes, err := backup.Create(ctx, srcStore, passphrase)
	if err != nil {
		return fmt.Errorf("create pre-migration safety backup: %w", err)
	}
	bakPath := filepath.Join(backupDir, "pre-migrate-"+bakRes.Filename)
	if err := os.WriteFile(bakPath, bakRes.Data, 0o600); err != nil {
		return fmt.Errorf("write pre-migration backup: %w", err)
	}
	_, _ = fmt.Fprintf(stdout, "Safety backup created : %s (sha256=%s)\n", bakPath, bakRes.SHA256[:16])

	if dstEngine == database.EngineSQLite {
		if err := os.MkdirAll(filepath.Dir(dstDSN), 0o700); err != nil {
			return fmt.Errorf("create target sqlite dir: %w", err)
		}
	}

	dstStore, err := database.OpenWithConfig(database.OpenConfig{
		Type: dstEngine,
		DSN:  dstDSN,
		Path: dstDSN,
	}, enc)
	if err != nil {
		return fmt.Errorf("open target %s database: %w", dstEngine, err)
	}
	defer dstStore.Close()

	report, err := database.MigrateDatabase(ctx, srcStore, dstStore)
	if err != nil {
		return fmt.Errorf("migrate data: %w", err)
	}

	if !*skipConfigWrite {
		envTarget := strings.TrimSpace(*configEnv)
		if err := config.PersistDBConfig(cfg.DataDir, envTarget, dstEngine, dstDSN); err != nil {
			if err2 := config.PersistDBConfig(cfg.DataDir, "", dstEngine, dstDSN); err2 != nil {
				return fmt.Errorf("persist db config: %w", err)
			}
			_, _ = fmt.Fprintf(stdout, "Warning: could not write %s (%v); persisted to %s/db_config.json\n", envTarget, err, cfg.DataDir)
		}
	}

	_, _ = fmt.Fprintf(stdout, "Database migration complete: %s -> %s (%d total rows verified)\n", report.FromEngine, report.ToEngine, report.TotalRows)
	return nil
}

func cliEnrollLocalNode(cfg *config.Config, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("enroll-local-node", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	nameFlag := fs.String("name", "Local Server", "Node display name")
	outputDir := fs.String("output-dir", "/etc/mixgate/node_mix", "Directory to write node_mix credentials")
	publicIPFlag := fs.String("public-ip", "", "Public IPv4 or hostname for client configs")
	if err := fs.Parse(args); err != nil {
		return err
	}

	nodeName := strings.TrimSpace(*nameFlag)
	if nodeName == "" {
		nodeName = "Local Server"
	}
	credDir := strings.TrimSpace(*outputDir)
	if credDir == "" {
		credDir = "/etc/mixgate/node_mix"
	}

	store, err := openStoreForCLI(cfg)
	if err != nil {
		return err
	}
	defer store.Close()

	ctx := context.Background()
	applyDBSettingsToConfig(ctx, store, cfg)

	pubHost := strings.TrimSpace(*publicIPFlag)
	if pubHost == "" {
		pubHost = strings.TrimSpace(cfg.PublicIP)
	}
	if pubHost == "" {
		pubHost = detectPublicIPv4CLI()
	}
	if pubHost == "" {
		pubHost = "127.0.0.1"
	}

	ca, err := pki.EnsureCA(ctx, store, cfg.PanelDomain, pubHost)
	if err != nil {
		return fmt.Errorf("ensure master CA: %w", err)
	}

	keyPEM, csrPEM, err := pki.GenerateClientKeyAndCSR("node_mix", pki.DefaultRSAKeyBits)
	if err != nil {
		return fmt.Errorf("generate local node key and CSR: %w", err)
	}

	nodeUUID := uuid.NewString()
	clientCertPEM, fingerprint, err := ca.SignAgentCSRWithRole(csrPEM, nodeUUID, models.NodeRoleMix, 365*24*time.Hour)
	if err != nil {
		return fmt.Errorf("sign local node cert: %w", err)
	}

	existingNodes, _ := store.ListNodes(ctx)
	var existingID int64
	for _, n := range existingNodes {
		if strings.EqualFold(n.Name, nodeName) {
			existingID = n.ID
			break
		}
	}
	if existingID > 0 {
		_ = store.DeleteNode(ctx, existingID)
	}

	node := &models.Node{
		NodeUUID:        nodeUUID,
		Name:            nodeName,
		Host:            pubHost,
		NodeRole:        models.NodeRoleMix,
		AgentVersion:    version.Version,
		CertFingerprint: fingerprint,
		Status:          "offline",
		ErrorLogs:       []string{},
	}
	nodeID, err := store.CreateNode(ctx, node)
	if err != nil {
		return fmt.Errorf("register local node in database: %w", err)
	}

	if err := os.MkdirAll(credDir, 0o700); err != nil {
		return fmt.Errorf("create node_mix credential dir: %w", err)
	}
	if err := os.WriteFile(filepath.Join(credDir, "agent.key"), keyPEM, 0o600); err != nil {
		return fmt.Errorf("write agent.key: %w", err)
	}
	if err := os.WriteFile(filepath.Join(credDir, "agent.crt"), clientCertPEM, 0o644); err != nil {
		return fmt.Errorf("write agent.crt: %w", err)
	}
	if err := os.WriteFile(filepath.Join(credDir, "ca.crt"), ca.CertPEM, 0o644); err != nil {
		return fmt.Errorf("write ca.crt: %w", err)
	}

	agentCfg := &nodeagent.Config{
		NodeID:      nodeID,
		NodeUUID:    nodeUUID,
		MasterHost:  "127.0.0.1",
		MasterURL:   fmt.Sprintf("http://127.0.0.1:%d", cfg.PanelPort),
		ControlPort: cfg.ControlPort,
		ServerName:  "mixgate-master",
	}
	cfgBytes, _ := json.MarshalIndent(agentCfg, "", "  ")
	if err := os.WriteFile(filepath.Join(credDir, "agent.json"), cfgBytes, 0o600); err != nil {
		return fmt.Errorf("write agent.json: %w", err)
	}

	_ = store.InsertAuditLog(ctx, nil, "cli.enroll_local_node", "node", strconv.FormatInt(nodeID, 10), "127.0.0.1", map[string]any{
		"node_name": nodeName,
		"node_uuid": nodeUUID,
		"host":      pubHost,
	})

	_, _ = fmt.Fprintf(stdout, "NODE_ID=%d\nNODE_UUID=%s\nNODE_NAME=%s\nPUBLIC_HOST=%s\nCRED_DIR=%s\n", nodeID, nodeUUID, nodeName, pubHost, credDir)
	return nil
}

func detectPublicIPv4CLI() string {
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("https://api.ipify.org")
	if err == nil {
		defer resp.Body.Close()
		raw, rErr := io.ReadAll(io.LimitReader(resp.Body, 64))
		if rErr == nil {
			ip := net.ParseIP(strings.TrimSpace(string(raw)))
			if ip != nil && ip.To4() != nil {
				return ip.String()
			}
		}
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil && ipNet.IP.To4() != nil && !ipNet.IP.IsLoopback() {
				return ipNet.IP.String()
			}
		}
	}
	return ""
}
