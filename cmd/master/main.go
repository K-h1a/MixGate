package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"mixgate/internal/agenthub"
	"mixgate/internal/api"
	"mixgate/internal/auth"
	"mixgate/internal/config"
	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/models"
	"mixgate/internal/nginxmgr"
	"mixgate/internal/panelpoller"
	"mixgate/internal/pki"
	"mixgate/internal/subserver"
	"mixgate/internal/tlsmgr"
	"mixgate/web"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] != "serve" {
		if os.Args[1] == "version" {
			_ = runCLI(nil, os.Args[1:], os.Stdout)
			return
		}
		cfg, err := config.Load()
		if err != nil {
			log.Fatalf("mixgate master config failed: %v", err)
		}
		if err := runCLI(cfg, os.Args[1:], os.Stdout); err != nil {
			log.Fatalf("mixgate master %s failed: %v", os.Args[1], err)
		}
		return
	}
	if err := run(); err != nil {
		log.Fatalf("mixgate master failed: %v", err)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	masterKey, err := crypto.LoadOrCreateMasterKey(cfg.MasterKeyHex, cfg.MasterKeyPath)
	if err != nil {
		return fmt.Errorf("load master key: %w", err)
	}
	enc, err := crypto.NewEncryptor(masterKey)
	if err != nil {
		return fmt.Errorf("init encryptor: %w", err)
	}

	store, err := database.OpenWithConfig(database.OpenConfig{
		Type: cfg.DBType,
		DSN:  cfg.DBDSN,
		Path: cfg.DBPath,
	}, enc)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer store.Close()

	ctx := context.Background()
	applyDBSettingsToConfig(ctx, store, cfg)
	jwtSecret, err := loadOrCreateJWTSecret(ctx, store, cfg.JWTSecret)
	if err != nil {
		return fmt.Errorf("init jwt secret: %w", err)
	}

	if err := bootstrapSuperAdmin(ctx, store, cfg, os.Stdout); err != nil {
		return fmt.Errorf("bootstrap super admin: %w", err)
	}

	authMgr, err := auth.NewManager(jwtSecret, 24*time.Hour, cfg.SecureCookies)
	if err != nil {
		return fmt.Errorf("init auth manager: %w", err)
	}

	limiter := auth.NewRateLimiter(5, 15*time.Minute, 15*time.Minute)
	webFS, err := web.DistFS()
	if err != nil {
		return fmt.Errorf("load embedded web assets: %w", err)
	}

	ca, err := pki.EnsureCA(ctx, store, cfg.PanelDomain, cfg.PublicIP)
	if err != nil {
		return fmt.Errorf("init master CA: %w", err)
	}
	hub := agenthub.NewHub(store, ca)

	apiServer := api.NewServer(cfg, store, authMgr, limiter, webFS)
	apiServer.SetControlPlane(ca, hub)
	restartCh := make(chan struct{}, 1)
	apiServer.SetRestartFunc(func() {
		select {
		case restartCh <- struct{}{}:
		default:
		}
	})
	hooks := apiServer.EnableWebhooks(2)
	defer hooks.Stop()

	tgBot := apiServer.TelegramBot()
	tgBot.Start()
	defer tgBot.Stop()

	tlsMgr := apiServer.TLSManager()
	tlsMgr.StartRenewalLoop(ctx, nil)
	defer tlsMgr.StopRenewalLoop()
	nginxProxyHTTP := nginxmgr.IsNginxHTTPProxyActive()
	var activeTLS *tls.Config
	if tlsMgr.Enabled(ctx) && !nginxProxyHTTP {
		activeTLS = tlsMgr.TLSConfig()
	}

	panelBindHost := cfg.PanelHost
	subBindHost := cfg.SubHost
	if nginxProxyHTTP || store.GetSettingOrDefault(ctx, "strict_domain_lock", "false") == "true" {
		if _, stErr := os.Stat(nginxmgr.DefaultSitesEnabled); stErr == nil {
			if cfg.PanelDomain != "" && (panelBindHost == "" || panelBindHost == "0.0.0.0") {
				panelBindHost = "127.0.0.1"
			}
			if cfg.SubDomain != "" && (subBindHost == "" || subBindHost == "0.0.0.0") {
				subBindHost = "127.0.0.1"
			}
		}
	}

	panelScheme := "http"
	if activeTLS != nil || nginxmgr.HasActiveHTTPSForDomain(cfg.PanelDomain) {
		panelScheme = "https"
	}
	superPath := ""
	if super, sErr := findSuperAdmin(ctx, store); sErr == nil && super != nil {
		superPath = super.CustomPath
	}
	displayPanelURL := resolvePanelDisplayURL(ctx, store, cfg, superPath)
	displaySubURL := subserver.BaseURL(ctx, store, cfg)

	panelHTTP := &http.Server{
		Addr:              fmt.Sprintf("%s:%d", panelBindHost, cfg.PanelPort),
		Handler:           apiServer.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      12 * time.Minute,
		IdleTimeout:       120 * time.Second,
	}

	subSrv := subserver.New(subserver.Options{
		Host:     subBindHost,
		Port:     cfg.SubPort,
		Store:    store,
		Config:   cfg,
		Exporter: apiServer,
		TLS:      activeTLS,
	})
	poller := panelpoller.New(store, 30*time.Second)
	poller.Start()
	defer poller.Stop()

	errCh := make(chan error, 3)
	go func() {
		log.Printf("MixGate Admin Panel listening on %s (scheme=%s, url=%s)", panelHTTP.Addr, panelScheme, displayPanelURL)
		var serveErr error
		if activeTLS != nil {
			ln, lnErr := net.Listen("tcp", panelHTTP.Addr)
			if lnErr != nil {
				errCh <- fmt.Errorf("panel listen: %w", lnErr)
				return
			}
			serveErr = panelHTTP.Serve(tlsmgr.NewHTTPSRedirectListener(ln, activeTLS))
		} else {
			serveErr = panelHTTP.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- fmt.Errorf("panel server: %w", serveErr)
		}
	}()

	go func() {
		log.Printf("MixGate Subscription Server listening on %s:%d (url=%s)", subBindHost, cfg.SubPort, displaySubURL)
		if serveErr := subSrv.Start(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- fmt.Errorf("sub server: %w", serveErr)
		}
	}()

	go func() {
		controlAddr := fmt.Sprintf("%s:%d", cfg.ControlHost, cfg.ControlPort)
		log.Printf("MixGate mTLS Agent Control Plane listening on %s", controlAddr)
		if serveErr := hub.Start(controlAddr); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- fmt.Errorf("control plane server: %w", serveErr)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Printf("Received signal %s, shutting down...", sig)
	case <-restartCh:
		log.Printf("Panel restart requested via dashboard, exiting cleanly for supervisor restart...")
	case serveErr := <-errCh:
		return serveErr
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = panelHTTP.Shutdown(shutdownCtx)
	_ = subSrv.Shutdown(shutdownCtx)
	_ = hub.Shutdown(shutdownCtx)
	return nil
}

func loadOrCreateJWTSecret(ctx context.Context, store *database.Store, envSecret string) (string, error) {
	if len(envSecret) >= 32 {
		return envSecret, nil
	}
	existing, _, err := store.GetSetting(ctx, "jwt_secret")
	if err == nil && len(existing) >= 32 {
		return existing, nil
	}
	if err != nil && !errors.Is(err, database.ErrNotFound) {
		return "", err
	}
	generated, err := crypto.RandomTokenHex(32)
	if err != nil {
		return "", err
	}
	if err := store.SetSetting(ctx, "jwt_secret", generated, true); err != nil {
		return "", err
	}
	return generated, nil
}

func bootstrapSuperAdmin(ctx context.Context, store *database.Store, cfg *config.Config, out io.Writer) error {
	count, err := store.CountAdmins(ctx)
	if err != nil {
		return err
	}
	if count > 0 {
		return nil
	}

	username := "admin"
	password, err := crypto.RandomPassword(20)
	if err != nil {
		return err
	}
	customPath, err := config.RandomCustomPath()
	if err != nil {
		return err
	}
	passHash, err := crypto.HashPassword(password)
	if err != nil {
		return err
	}

	admin := &models.Admin{
		Username:     username,
		PasswordHash: passHash,
		Role:         models.RoleSuperAdmin,
		CustomPath:   customPath,
		Permissions: models.AdminPermissions{
			AllowedNodes:       []int64{},
			AllowedInbounds:    []int64{},
			CanCreateClient:    true,
			CanEditClient:      true,
			CanDeleteClient:    true,
			CanManageNodes:     true,
			CanViewStats:       true,
			CanManageInbounds:  true,
			CanManageOutbounds: true,
			CanManageRouting:   true,
			CanViewDocs:        true,
		},
		Enabled: true,
	}

	id, err := store.CreateAdmin(ctx, admin)
	if err != nil {
		return err
	}

	_ = store.InsertAuditLog(ctx, &id, "system.bootstrap", "admin", fmt.Sprintf("%d", id), "127.0.0.1", map[string]any{
		"username":    username,
		"custom_path": customPath,
	})

	if out == nil {
		out = os.Stdout
	}
	fmt.Fprintln(out, "========================================================")
	fmt.Fprintln(out, " MixGate Initial Super-Admin Credentials (One-Time View)")
	fmt.Fprintln(out, "========================================================")
	fmt.Fprintf(out, " Panel URL Path : %s\n", customPath)
	fmt.Fprintf(out, " Panel Port     : %d\n", cfg.PanelPort)
	fmt.Fprintf(out, " Sub Port       : %d\n", cfg.SubPort)
	fmt.Fprintf(out, " Username       : %s\n", username)
	fmt.Fprintf(out, " Password       : %s\n", password)
	fmt.Fprintln(out, "========================================================")
	return nil
}
