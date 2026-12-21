package tlsmgr

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"mixgate/internal/database"
	"mixgate/internal/nginxmgr"
)

const (
	ModeNone   = "none"
	ModeCustom = "custom"
	ModeUpload = "upload"
	ModeACME   = "acme"

	keyMode          = "ssl_mode"
	keyCertPath      = "ssl_cert_path"
	keyKeyPath       = "ssl_key_path"
	keyCertPEM       = "ssl_cert_pem"
	keyKeyPEM        = "ssl_key_pem"
	keySubCertPath   = "ssl_sub_cert_path"
	keySubKeyPath    = "ssl_sub_key_path"
	keySubCertPEM    = "ssl_sub_cert_pem"
	keySubKeyPEM     = "ssl_sub_key_pem"
	keyACMEEmail     = "ssl_acme_email"
	keyPanelDomain   = "panel_domain"
	keySubDomain     = "sub_domain"
	certCacheTTL     = 20 * time.Second
	acmeCacheSubPath = "acme"
)

type Config struct {
	Mode        string `json:"mode"`
	CertPath    string `json:"cert_path"`
	KeyPath     string `json:"key_path"`
	HasUpload   bool   `json:"has_uploaded_cert"`
	SubCertPath string `json:"sub_cert_path"`
	SubKeyPath  string `json:"sub_key_path"`
	HasSubCert  bool   `json:"has_uploaded_sub_cert"`
	ACMEEmail   string `json:"acme_email"`
}

type CertStatus struct {
	Role      string    `json:"role"`
	Domain    string    `json:"domain"`
	Source    string    `json:"source"`
	Active    bool      `json:"active"`
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	SANs      []string  `json:"sans"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	DaysLeft  int       `json:"days_left"`
	Error     string    `json:"error,omitempty"`
}

type IssueACMEResult struct {
	InstalledNginx bool         `json:"installed_nginx"`
	NginxApplied   bool         `json:"nginx_applied"`
	Certificates   []CertStatus `json:"certificates"`
	Message        string       `json:"message"`
}

type cachedCert struct {
	cert    *tls.Certificate
	loaded  time.Time
	cacheID string
}

type Manager struct {
	store      *database.Store
	dataDir    string
	certsDir   string
	webrootDir string
	issuer     *ACMEIssuer
	acme       *autocert.Manager

	mu               sync.Mutex
	cache            map[string]*cachedCert
	lastRenewalErr   string
	lastRenewalAt    time.Time
	consecutiveFails int

	renewCancel context.CancelFunc
}

type RenewalState struct {
	LastError        string    `json:"last_error,omitempty"`
	LastAttemptAt    time.Time `json:"last_attempt_at,omitempty"`
	ConsecutiveFails int       `json:"consecutive_fails"`
}

func (m *Manager) RenewalState() RenewalState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return RenewalState{
		LastError:        m.lastRenewalErr,
		LastAttemptAt:    m.lastRenewalAt,
		ConsecutiveFails: m.consecutiveFails,
	}
}

func New(store *database.Store, dataDir string) *Manager {
	certsDir := DefaultCertsDir
	webrootDir := DefaultWebrootDir
	if cleanData := strings.TrimSpace(dataDir); cleanData != "" && cleanData != "/var/lib/mixgate" {
		certsDir = filepath.Join(cleanData, "certs")
		webrootDir = filepath.Join(cleanData, "acme-webroot")
	}
	m := &Manager{
		store:      store,
		dataDir:    dataDir,
		certsDir:   certsDir,
		webrootDir: webrootDir,
		issuer:     NewACMEIssuer(certsDir, webrootDir),
		cache:      make(map[string]*cachedCert),
	}
	m.acme = &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Cache:      autocert.DirCache(filepath.Join(dataDir, acmeCacheSubPath)),
		HostPolicy: m.acmeHostPolicy,
		Email:      "",
	}
	return m
}

func (m *Manager) CertsDir() string {
	return m.certsDir
}

func (m *Manager) WebrootDir() string {
	return m.webrootDir
}

func (m *Manager) Issuer() *ACMEIssuer {
	return m.issuer
}

func (m *Manager) LoadConfig(ctx context.Context) Config {
	mode := strings.TrimSpace(m.store.GetSettingOrDefault(ctx, keyMode, ModeNone))
	if mode == "" {
		mode = ModeNone
	}
	return Config{
		Mode:        mode,
		CertPath:    m.store.GetSettingOrDefault(ctx, keyCertPath, ""),
		KeyPath:     m.store.GetSettingOrDefault(ctx, keyKeyPath, ""),
		HasUpload:   m.store.GetSettingOrDefault(ctx, keyCertPEM, "") != "" && m.store.GetSettingOrDefault(ctx, keyKeyPEM, "") != "",
		SubCertPath: m.store.GetSettingOrDefault(ctx, keySubCertPath, ""),
		SubKeyPath:  m.store.GetSettingOrDefault(ctx, keySubKeyPath, ""),
		HasSubCert:  m.store.GetSettingOrDefault(ctx, keySubCertPEM, "") != "" && m.store.GetSettingOrDefault(ctx, keySubKeyPEM, "") != "",
		ACMEEmail:   m.store.GetSettingOrDefault(ctx, keyACMEEmail, ""),
	}
}

type UpdateRequest struct {
	Mode        string
	CertPath    string
	KeyPath     string
	SubCertPath string
	SubKeyPath  string
	ACMEEmail   string
}

func validPath(p string) bool {
	return !strings.ContainsRune(p, 0) && (p == "" || filepath.IsAbs(p))
}

func (m *Manager) Update(ctx context.Context, req UpdateRequest) error {
	mode := strings.TrimSpace(req.Mode)
	switch mode {
	case ModeNone, ModeCustom, ModeUpload, ModeACME:
	default:
		return errors.New("mode must be none, custom, upload or acme")
	}
	if !validPath(req.CertPath) || !validPath(req.KeyPath) || !validPath(req.SubCertPath) || !validPath(req.SubKeyPath) {
		return errors.New("certificate paths must be absolute")
	}
	if mode == ModeCustom {
		if req.CertPath == "" || req.KeyPath == "" {
			return errors.New("cert_path and key_path are required for custom mode")
		}
		if _, err := tls.LoadX509KeyPair(req.CertPath, req.KeyPath); err != nil {
			return fmt.Errorf("custom certificate invalid: %w", err)
		}
	}
	if req.SubCertPath != "" || req.SubKeyPath != "" {
		if req.SubCertPath == "" || req.SubKeyPath == "" {
			return errors.New("sub cert path and key path must be provided together")
		}
		if _, err := tls.LoadX509KeyPair(req.SubCertPath, req.SubKeyPath); err != nil {
			return fmt.Errorf("sub certificate invalid: %w", err)
		}
	}
	if mode == ModeUpload {
		cfg := m.LoadConfig(ctx)
		if !cfg.HasUpload {
			return errors.New("upload a PEM certificate and key first")
		}
	}
	if mode == ModeACME {
		if strings.TrimSpace(m.store.GetSettingOrDefault(ctx, keyPanelDomain, "")) == "" && strings.TrimSpace(m.store.GetSettingOrDefault(ctx, keySubDomain, "")) == "" {
			return errors.New("set a panel or sub domain before enabling Let's Encrypt")
		}
	}
	values := map[string]string{
		keyMode:        mode,
		keyCertPath:    req.CertPath,
		keyKeyPath:     req.KeyPath,
		keySubCertPath: req.SubCertPath,
		keySubKeyPath:  req.SubKeyPath,
		keyACMEEmail:   strings.TrimSpace(req.ACMEEmail),
	}
	for k, v := range values {
		if err := m.store.SetSetting(ctx, k, v, false); err != nil {
			return err
		}
	}
	m.invalidate()
	return nil
}

func ValidatePair(certPEM, keyPEM string) (*x509.Certificate, error) {
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, fmt.Errorf("invalid certificate/key pair: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("invalid certificate: %w", err)
	}
	return leaf, nil
}

func (m *Manager) Upload(ctx context.Context, target string, certPEM, keyPEM string) error {
	if _, err := ValidatePair(certPEM, keyPEM); err != nil {
		return err
	}
	switch target {
	case "panel":
		if err := m.store.SetSetting(ctx, keyCertPEM, certPEM, false); err != nil {
			return err
		}
		if err := m.store.SetSetting(ctx, keyKeyPEM, keyPEM, true); err != nil {
			return err
		}
		if err := m.store.SetSetting(ctx, keyMode, ModeUpload, false); err != nil {
			return err
		}
	case "sub":
		if err := m.store.SetSetting(ctx, keySubCertPEM, certPEM, false); err != nil {
			return err
		}
		if err := m.store.SetSetting(ctx, keySubKeyPEM, keyPEM, true); err != nil {
			return err
		}
	default:
		return errors.New("target must be panel or sub")
	}
	m.invalidate()
	return nil
}

func (m *Manager) invalidate() {
	m.mu.Lock()
	m.cache = make(map[string]*cachedCert)
	m.mu.Unlock()
}

func (m *Manager) domains(ctx context.Context) (string, string) {
	return strings.ToLower(strings.TrimSpace(m.store.GetSettingOrDefault(ctx, keyPanelDomain, ""))),
		strings.ToLower(strings.TrimSpace(m.store.GetSettingOrDefault(ctx, keySubDomain, "")))
}

func (m *Manager) acmeHostPolicy(ctx context.Context, host string) error {
	panel, sub := m.domains(ctx)
	h := strings.ToLower(host)
	if h != "" && (h == panel || h == sub) {
		return nil
	}
	return fmt.Errorf("host %q is not a configured domain", host)
}

func (m *Manager) Enabled(ctx context.Context) bool {
	return m.LoadConfig(ctx).Mode != ModeNone
}

func (m *Manager) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: m.getCertificate,
		NextProtos:     []string{"h2", "http/1.1", "acme-tls/1"},
	}
}

func (m *Manager) HTTPChallengeHandler(fallback http.Handler) http.Handler {
	fs := http.FileServer(http.Dir(m.webrootDir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
			fs.ServeHTTP(w, r)
			return
		}
		if fallback != nil {
			fallback.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	})
}

func (m *Manager) IssueACME(ctx context.Context, domain, email, subDomain string) error {
	_, err := m.IssueACMEWithResult(ctx, domain, email, subDomain, 2053, 2096, true, "")
	return err
}

func (m *Manager) IssueACMEWithResult(
	ctx context.Context,
	domain, email, subDomain string,
	panelPort, subPort int,
	strictDomainLock bool,
	expectedIP string,
) (IssueACMEResult, error) {
	cleanDomain := strings.ToLower(strings.TrimSpace(domain))
	cleanSub := strings.ToLower(strings.TrimSpace(subDomain))
	if cleanDomain == "" && cleanSub == "" {
		return IssueACMEResult{}, errors.New("panel domain or subscription domain is required")
	}
	cleanEmail := strings.TrimSpace(email)
	if cleanEmail == "" {
		cleanEmail = strings.TrimSpace(m.store.GetSettingOrDefault(ctx, keyACMEEmail, ""))
	}

	if cleanDomain != "" {
		if err := m.store.SetSetting(ctx, keyPanelDomain, cleanDomain, false); err != nil {
			return IssueACMEResult{}, err
		}
	}
	if cleanSub != "" {
		if err := m.store.SetSetting(ctx, keySubDomain, cleanSub, false); err != nil {
			return IssueACMEResult{}, err
		}
	}
	if cleanEmail != "" {
		if err := m.store.SetSetting(ctx, keyACMEEmail, cleanEmail, false); err != nil {
			return IssueACMEResult{}, err
		}
	}
	if err := m.store.SetSetting(ctx, keyMode, ModeACME, false); err != nil {
		return IssueACMEResult{}, err
	}
	m.invalidate()

	targets := make([]string, 0, 2)
	if cleanDomain != "" {
		targets = append(targets, cleanDomain)
	}
	if cleanSub != "" && cleanSub != cleanDomain {
		targets = append(targets, cleanSub)
	}

	var res IssueACMEResult
	nginxReady := false
	if runtime.GOOS == "linux" {
		installedNow, nErr := nginxmgr.ApplyACMEChallengeConfig(ctx, targets, m.webrootDir)
		if nErr == nil {
			nginxReady = true
			res.InstalledNginx = installedNow
		}
	}

	var challengeSrv *http.Server
	if !nginxReady {
		_ = os.MkdirAll(filepath.Join(m.webrootDir, ".well-known", "acme-challenge"), 0o755)
		if ln, lnErr := net.Listen("tcp", ":80"); lnErr == nil {
			challengeSrv = &http.Server{
				Handler:           m.HTTPChallengeHandler(nil),
				ReadHeaderTimeout: 10 * time.Second,
			}
			go func() {
				_ = challengeSrv.Serve(ln)
			}()
			defer func() {
				shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = challengeSrv.Shutdown(shutCtx)
			}()
		}
	}

	for _, host := range targets {
		if _, err := m.issuer.IssueDomain(ctx, host, cleanEmail); err != nil {
			res.Certificates = m.Status(ctx)
			return res, err
		}
	}
	m.invalidate()

	if runtime.GOOS == "linux" {
		applyRes, applyErr := nginxmgr.ApplyNginxConfig(ctx, nginxmgr.Config{
			PanelDomain:      cleanDomain,
			SubDomain:        cleanSub,
			PanelPort:        panelPort,
			SubPort:          subPort,
			StrictDomainLock: strictDomainLock,
			CertsDir:         m.certsDir,
			ACMEWebroot:      m.webrootDir,
		}, expectedIP, false)
		if applyErr == nil && applyRes.Applied {
			res.NginxApplied = true
			if applyRes.InstalledNginx {
				res.InstalledNginx = true
			}
		}
	}

	res.Certificates = m.Status(ctx)
	res.Message = "Let's Encrypt SSL certificates issued and activated successfully"
	return res, nil
}

func (m *Manager) StartRenewalLoop(ctx context.Context, onRenewed func()) {
	m.mu.Lock()
	if m.renewCancel != nil {
		m.mu.Unlock()
		return
	}
	loopCtx, cancel := context.WithCancel(ctx)
	m.renewCancel = cancel
	m.mu.Unlock()

	go func() {
		nextDelay := 5 * time.Minute
		for {
			timer := time.NewTimer(nextDelay)
			select {
			case <-loopCtx.Done():
				timer.Stop()
				return
			case <-timer.C:
				_, hadErr := m.renewDueCertificatesWithStatus(loopCtx, onRenewed)
				if hadErr {
					m.mu.Lock()
					fails := m.consecutiveFails
					m.mu.Unlock()
					backoff := 15 * time.Minute
					for i := 1; i < fails && backoff < 24*time.Hour; i++ {
						backoff *= 2
					}
					if backoff > 24*time.Hour {
						backoff = 24 * time.Hour
					}
					nextDelay = backoff
				} else {
					nextDelay = 24 * time.Hour
				}
			}
		}
	}()
}

func (m *Manager) StopRenewalLoop() {
	m.mu.Lock()
	cancel := m.renewCancel
	m.renewCancel = nil
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (m *Manager) RenewDueCertificates(ctx context.Context, onRenewed func()) bool {
	renewed, _ := m.renewDueCertificatesWithStatus(ctx, onRenewed)
	return renewed
}

func (m *Manager) renewDueCertificatesWithStatus(ctx context.Context, onRenewed func()) (bool, bool) {
	cfg := m.LoadConfig(ctx)
	if cfg.Mode != ModeACME {
		return false, false
	}
	panelDomain, subDomain := m.domains(ctx)
	targets := make([]string, 0, 2)
	if panelDomain != "" {
		targets = append(targets, panelDomain)
	}
	if subDomain != "" && subDomain != panelDomain {
		targets = append(targets, subDomain)
	}
	if len(targets) == 0 {
		return false, false
	}

	renewedAny := false
	var lastErr error
	attempted := false
	for _, host := range targets {
		if !m.issuer.NeedsRenewal(host) {
			continue
		}
		attempted = true
		renewCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		_, err := m.issuer.IssueDomain(renewCtx, host, cfg.ACMEEmail)
		cancel()
		if err != nil {
			lastErr = err
			log.Printf("acme auto-renewal for %s failed: %v", host, err)
			continue
		}
		renewedAny = true
	}

	if attempted {
		m.mu.Lock()
		m.lastRenewalAt = time.Now().UTC()
		if lastErr != nil {
			m.lastRenewalErr = lastErr.Error()
			m.consecutiveFails++
		} else {
			m.lastRenewalErr = ""
			m.consecutiveFails = 0
		}
		m.mu.Unlock()
	}

	if renewedAny {
		m.invalidate()
		if onRenewed != nil {
			onRenewed()
		} else if runtime.GOOS == "linux" {
			panelPort, _ := strconv.Atoi(m.store.GetSettingOrDefault(ctx, "panel_port", "2053"))
			subPort, _ := strconv.Atoi(m.store.GetSettingOrDefault(ctx, "sub_port", "2096"))
			strictLock := strings.EqualFold(m.store.GetSettingOrDefault(ctx, "strict_domain_lock", "true"), "true")
			_, _ = nginxmgr.ApplyNginxConfig(ctx, nginxmgr.Config{
				PanelDomain:      panelDomain,
				SubDomain:        subDomain,
				PanelPort:        panelPort,
				SubPort:          subPort,
				StrictDomainLock: strictLock,
				CertsDir:         m.certsDir,
				ACMEWebroot:      m.webrootDir,
			}, "", false)
		}
	}
	return renewedAny, lastErr != nil
}

func (m *Manager) loadPair(cacheID, certPath, keyPath, certPEM, keyPEM string) (*tls.Certificate, error) {
	m.mu.Lock()
	cached := m.cache[cacheID]
	m.mu.Unlock()
	if cached != nil && time.Since(cached.loaded) < certCacheTTL {
		return cached.cert, nil
	}
	var pair tls.Certificate
	var err error
	if certPEM != "" {
		pair, err = tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	} else {
		pair, err = tls.LoadX509KeyPair(certPath, keyPath)
	}
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.cache[cacheID] = &cachedCert{cert: &pair, loaded: time.Now(), cacheID: cacheID}
	m.mu.Unlock()
	return &pair, nil
}

func (m *Manager) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	ctx := context.Background()
	cfg := m.LoadConfig(ctx)
	panelDomain, subDomain := m.domains(ctx)
	sni := strings.ToLower(hello.ServerName)

	if subDomain != "" && subDomain != panelDomain && sni == subDomain && cfg.Mode != ModeACME {
		if cfg.HasSubCert {
			return m.loadPair("sub-upload", "", "", m.store.GetSettingOrDefault(ctx, keySubCertPEM, ""), m.store.GetSettingOrDefault(ctx, keySubKeyPEM, ""))
		}
		if cfg.SubCertPath != "" && cfg.SubKeyPath != "" {
			return m.loadPair("sub-path", cfg.SubCertPath, cfg.SubKeyPath, "", "")
		}
	}

	switch cfg.Mode {
	case ModeCustom:
		return m.loadPair("panel-path", cfg.CertPath, cfg.KeyPath, "", "")
	case ModeUpload:
		return m.loadPair("panel-upload", "", "", m.store.GetSettingOrDefault(ctx, keyCertPEM, ""), m.store.GetSettingOrDefault(ctx, keyKeyPEM, ""))
	case ModeACME:
		if sni == "" {
			sni = panelDomain
			if sni == "" {
				sni = subDomain
			}
			hello.ServerName = sni
		}
		if certPath, keyPath, ok := m.issuer.CertPaths(sni); ok {
			return m.loadPair("acme-"+sni, certPath, keyPath, "", "")
		}
		m.acme.Email = cfg.ACMEEmail
		return m.acme.GetCertificate(hello)
	default:
		return nil, errors.New("tls is not enabled")
	}
}

func describe(role, domain, source string, leaf *x509.Certificate) CertStatus {
	daysLeft := int(time.Until(leaf.NotAfter).Hours() / 24)
	st := CertStatus{
		Role:      role,
		Domain:    domain,
		Source:    source,
		Active:    time.Now().Before(leaf.NotAfter) && time.Now().After(leaf.NotBefore.Add(-time.Minute)),
		Subject:   leaf.Subject.CommonName,
		Issuer:    leaf.Issuer.CommonName,
		SANs:      append(append([]string{}, leaf.DNSNames...), ipStrings(leaf)...),
		NotBefore: leaf.NotBefore,
		NotAfter:  leaf.NotAfter,
		DaysLeft:  daysLeft,
	}
	if st.Issuer == "" && len(leaf.Issuer.Organization) > 0 {
		st.Issuer = leaf.Issuer.Organization[0]
	}
	return st
}

func ipStrings(leaf *x509.Certificate) []string {
	out := make([]string, 0, len(leaf.IPAddresses))
	for _, ip := range leaf.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}

func leafFromPair(certPath, keyPath, certPEM, keyPEM string) (*x509.Certificate, error) {
	var pair tls.Certificate
	var err error
	if certPEM != "" {
		pair, err = tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	} else {
		pair, err = tls.LoadX509KeyPair(certPath, keyPath)
	}
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(pair.Certificate[0])
}

func leafFromACMECache(ctx context.Context, cache autocert.Cache, domain string) (*x509.Certificate, error) {
	data, err := cache.Get(ctx, domain)
	if err != nil {
		return nil, err
	}
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil, errors.New("no certificate in acme cache")
		}
		if block.Type == "CERTIFICATE" {
			return x509.ParseCertificate(block.Bytes)
		}
	}
}

func (m *Manager) leafForACMEDomain(ctx context.Context, domain string) (*x509.Certificate, error) {
	if certPath, keyPath, ok := m.issuer.CertPaths(domain); ok {
		return leafFromPair(certPath, keyPath, "", "")
	}
	if leaf, err := leafFromACMECache(ctx, m.acme.Cache, domain); err == nil {
		return leaf, nil
	}
	return nil, errors.New("certificate not yet issued; click Issue / Renew SSL Now to obtain a Let's Encrypt certificate")
}

func (m *Manager) Status(ctx context.Context) []CertStatus {
	cfg := m.LoadConfig(ctx)
	panelDomain, subDomain := m.domains(ctx)
	statuses := make([]CertStatus, 0, 2)
	if cfg.Mode == ModeNone {
		return statuses
	}

	var panelStatus CertStatus
	var leaf *x509.Certificate
	var err error
	switch cfg.Mode {
	case ModeCustom:
		leaf, err = leafFromPair(cfg.CertPath, cfg.KeyPath, "", "")
	case ModeUpload:
		leaf, err = leafFromPair("", "", m.store.GetSettingOrDefault(ctx, keyCertPEM, ""), m.store.GetSettingOrDefault(ctx, keyKeyPEM, ""))
	case ModeACME:
		domain := panelDomain
		if domain == "" {
			domain = subDomain
		}
		leaf, err = m.leafForACMEDomain(ctx, domain)
	}
	if err != nil {
		panelStatus = CertStatus{Role: "panel", Domain: panelDomain, Source: cfg.Mode, Active: false, Error: err.Error()}
	} else {
		panelStatus = describe("panel", panelDomain, cfg.Mode, leaf)
	}
	statuses = append(statuses, panelStatus)

	if subDomain != "" && subDomain != panelDomain {
		var subLeaf *x509.Certificate
		var subErr error
		source := cfg.Mode
		switch {
		case cfg.HasSubCert:
			source = ModeUpload
			subLeaf, subErr = leafFromPair("", "", m.store.GetSettingOrDefault(ctx, keySubCertPEM, ""), m.store.GetSettingOrDefault(ctx, keySubKeyPEM, ""))
		case cfg.SubCertPath != "" && cfg.SubKeyPath != "":
			source = ModeCustom
			subLeaf, subErr = leafFromPair(cfg.SubCertPath, cfg.SubKeyPath, "", "")
		case cfg.Mode == ModeACME:
			subLeaf, subErr = m.leafForACMEDomain(ctx, subDomain)
		default:
			subLeaf, subErr = leaf, err
		}
		if subErr != nil || subLeaf == nil {
			msg := "certificate unavailable"
			if subErr != nil {
				msg = subErr.Error()
			}
			statuses = append(statuses, CertStatus{Role: "sub", Domain: subDomain, Source: source, Active: false, Error: msg})
		} else {
			statuses = append(statuses, describe("sub", subDomain, source, subLeaf))
		}
	}
	return statuses
}
