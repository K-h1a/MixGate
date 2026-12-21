package tlsmgr

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/acme"

	"mixgate/internal/nginxmgr"
)

const (
	DefaultCertsDir   = nginxmgr.DefaultMixGateCertsDir
	DefaultWebrootDir = nginxmgr.DefaultACMEWebroot
	RenewalThreshold  = 30 * 24 * time.Hour
)

type IssuedCert struct {
	Domain    string
	CertPath  string
	KeyPath   string
	Issuer    string
	NotBefore time.Time
	NotAfter  time.Time
	DaysLeft  int
}

type ACMEIssuer struct {
	DirectoryURL        string
	CertsDir            string
	WebrootDir          string
	HTTPClient          *http.Client
	ChallengeListenAddr string
}

func NewACMEIssuer(certsDir, webrootDir string) *ACMEIssuer {
	if strings.TrimSpace(certsDir) == "" {
		certsDir = DefaultCertsDir
	}
	if strings.TrimSpace(webrootDir) == "" {
		webrootDir = DefaultWebrootDir
	}
	return &ACMEIssuer{
		DirectoryURL: acme.LetsEncryptURL,
		CertsDir:     certsDir,
		WebrootDir:   webrootDir,
	}
}

func (a *ACMEIssuer) loadOrCreateAccountKey() (*ecdsa.PrivateKey, error) {
	if err := os.MkdirAll(a.CertsDir, 0o700); err != nil {
		return nil, fmt.Errorf("create certs dir: %w", err)
	}
	keyPath := filepath.Join(a.CertsDir, "account.key")
	if raw, err := os.ReadFile(keyPath); err == nil {
		block, _ := pem.Decode(raw)
		if block != nil {
			if k, pErr := x509.ParseECPrivateKey(block.Bytes); pErr == nil {
				return k, nil
			}
			if kAny, pErr := x509.ParsePKCS8PrivateKey(block.Bytes); pErr == nil {
				if ec, ok := kAny.(*ecdsa.PrivateKey); ok {
					return ec, nil
				}
			}
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate acme account key: %w", err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal acme account key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if err := writeFileAtomic(keyPath, pemBytes, 0o600); err != nil {
		return nil, fmt.Errorf("persist acme account key: %w", err)
	}
	return key, nil
}

func writeFileAtomic(dst string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func ensureACMEWebrootPerms(webroot string) (string, error) {
	wellKnown := filepath.Join(webroot, ".well-known")
	challengeDir := filepath.Join(wellKnown, "acme-challenge")
	if err := os.MkdirAll(challengeDir, 0o755); err != nil {
		return "", err
	}
	_ = os.Chmod(webroot, 0o755)
	_ = os.Chmod(wellKnown, 0o755)
	_ = os.Chmod(challengeDir, 0o755)
	return challengeDir, nil
}

func isTCPAddrListening(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func verifyLocalACMEChallenge(ctx context.Context, probeAddr, domain, token, expectedBody string) bool {
	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	url := fmt.Sprintf("http://%s/.well-known/acme-challenge/%s", probeAddr, token)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	req.Host = domain
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(body)) == strings.TrimSpace(expectedBody)
}

func NewACMEChallengeHandler(webroot string) http.Handler {
	fs := http.FileServer(http.Dir(webroot))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			fs.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	})
}

func StartTempACMEChallengeServer(listenAddr, webroot string) (*http.Server, string, error) {
	if strings.TrimSpace(listenAddr) == "" {
		listenAddr = ":80"
	}
	if _, err := ensureACMEWebrootPerms(webroot); err != nil {
		return nil, "", fmt.Errorf("prepare acme challenge dir: %w", err)
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil && listenAddr == ":80" {
		ln, err = net.Listen("tcp4", "0.0.0.0:80")
	}
	if err != nil {
		return nil, "", err
	}
	srv := &http.Server{
		Handler:           NewACMEChallengeHandler(webroot),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	return srv, ln.Addr().String(), nil
}

func probeAddrForListen(listenAddr string) string {
	trimmed := strings.TrimSpace(listenAddr)
	if trimmed == "" || trimmed == ":80" || trimmed == "0.0.0.0:80" || trimmed == "[::]:80" {
		return "127.0.0.1:80"
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil || port == "" || port == "0" {
		return ""
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

func (a *ACMEIssuer) IssueDomain(ctx context.Context, domain, email string) (*IssuedCert, error) {
	cleanDomain := strings.ToLower(strings.TrimSpace(domain))
	if cleanDomain == "" {
		return nil, errors.New("domain is required")
	}
	if err := nginxmgr.ValidateDomain(cleanDomain); err != nil {
		return nil, err
	}

	acctKey, err := a.loadOrCreateAccountKey()
	if err != nil {
		return nil, err
	}

	dirURL := strings.TrimSpace(a.DirectoryURL)
	if dirURL == "" {
		dirURL = acme.LetsEncryptURL
	}
	client := &acme.Client{
		Key:          acctKey,
		DirectoryURL: dirURL,
		HTTPClient:   a.HTTPClient,
	}

	acct := &acme.Account{}
	if cleanEmail := strings.TrimSpace(email); cleanEmail != "" {
		if strings.HasPrefix(cleanEmail, "mailto:") {
			acct.Contact = []string{cleanEmail}
		} else {
			acct.Contact = []string{"mailto:" + cleanEmail}
		}
	}
	if _, err := client.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		var acmeErr *acme.Error
		if !errors.As(err, &acmeErr) || acmeErr.StatusCode != http.StatusConflict {
			return nil, fmt.Errorf("acme account registration failed: %w", err)
		}
	}

	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(cleanDomain))
	if err != nil {
		return nil, fmt.Errorf("acme authorize order for %s failed: %w", cleanDomain, err)
	}

	challengeDir, err := ensureACMEWebrootPerms(a.WebrootDir)
	if err != nil {
		return nil, fmt.Errorf("create acme challenge dir: %w", err)
	}

	listenAddr := strings.TrimSpace(a.ChallengeListenAddr)
	if listenAddr == "" {
		listenAddr = ":80"
	}
	probeAddr := probeAddrForListen(listenAddr)
	var tempSrv *http.Server
	tempBoundAddr := ""
	needTempServer := probeAddr == "" || !isTCPAddrListening(probeAddr)
	if needTempServer {
		if srv, boundAddr, sErr := StartTempACMEChallengeServer(listenAddr, a.WebrootDir); sErr == nil {
			tempSrv = srv
			tempBoundAddr = boundAddr
			defer func() {
				shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = tempSrv.Shutdown(shutCtx)
			}()
		} else if a.ChallengeListenAddr != "" {
			return nil, fmt.Errorf("start temporary acme http-01 server on %s: %w", listenAddr, sErr)
		}
	}

	for _, authzURL := range order.AuthzURLs {
		authz, aErr := client.GetAuthorization(ctx, authzURL)
		if aErr != nil {
			return nil, fmt.Errorf("get acme authorization for %s: %w", cleanDomain, aErr)
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		var httpChal *acme.Challenge
		for _, c := range authz.Challenges {
			if c.Type == "http-01" {
				httpChal = c
				break
			}
		}
		if httpChal == nil {
			return nil, fmt.Errorf("acme server did not offer http-01 challenge for %s", cleanDomain)
		}

		keyAuth, kErr := client.HTTP01ChallengeResponse(httpChal.Token)
		if kErr != nil {
			return nil, fmt.Errorf("compute http-01 challenge response: %w", kErr)
		}

		tokenName := filepath.Base(httpChal.Token)
		tokenFile := filepath.Join(challengeDir, tokenName)
		if wErr := writeFileAtomic(tokenFile, []byte(keyAuth), 0o644); wErr != nil {
			return nil, fmt.Errorf("write acme challenge token: %w", wErr)
		}
		_ = os.Chmod(tokenFile, 0o644)
		defer os.Remove(tokenFile)

		checkAddr := tempBoundAddr
		if checkAddr == "" {
			checkAddr = probeAddr
		}
		if checkAddr != "" && !verifyLocalACMEChallenge(ctx, checkAddr, cleanDomain, tokenName, keyAuth) {
			if tempSrv == nil && !isTCPAddrListening(probeAddr) {
				if srv, boundAddr, sErr := StartTempACMEChallengeServer(listenAddr, a.WebrootDir); sErr == nil {
					tempSrv = srv
					tempBoundAddr = boundAddr
					defer func() {
						shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
						defer cancel()
						_ = tempSrv.Shutdown(shutCtx)
					}()
					_ = verifyLocalACMEChallenge(ctx, boundAddr, cleanDomain, tokenName, keyAuth)
				}
			} else {
				log.Printf("acme local http-01 self-check did not match on %s for %s (continuing)", checkAddr, cleanDomain)
			}
		}

		if _, accErr := client.Accept(ctx, httpChal); accErr != nil {
			return nil, fmt.Errorf("accept http-01 challenge for %s: %w", cleanDomain, accErr)
		}
		if _, wErr := client.WaitAuthorization(ctx, authz.URI); wErr != nil {
			return nil, fmt.Errorf("http-01 validation failed for %s (verify DNS A-record points to this server and TCP port 80 is open in firewall): %w", cleanDomain, wErr)
		}
	}

	domainKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate domain private key: %w", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: cleanDomain},
		DNSNames: []string{cleanDomain},
	}, domainKey)
	if err != nil {
		return nil, fmt.Errorf("create csr for %s: %w", cleanDomain, err)
	}

	if _, err := client.WaitOrder(ctx, order.URI); err != nil {
		return nil, fmt.Errorf("acme order not ready for %s: %w", cleanDomain, err)
	}

	derChain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		return nil, fmt.Errorf("finalize acme certificate for %s: %w", cleanDomain, err)
	}
	if len(derChain) == 0 {
		return nil, fmt.Errorf("acme server returned empty certificate chain for %s", cleanDomain)
	}

	var chainBuf bytes.Buffer
	for _, der := range derChain {
		if err := pem.Encode(&chainBuf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			return nil, fmt.Errorf("encode certificate chain: %w", err)
		}
	}
	keyDER, err := x509.MarshalECPrivateKey(domainKey)
	if err != nil {
		return nil, fmt.Errorf("marshal domain key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	domainDir := filepath.Join(a.CertsDir, cleanDomain)
	if err := os.MkdirAll(domainDir, 0o755); err != nil {
		return nil, fmt.Errorf("create domain cert dir: %w", err)
	}
	certPath := filepath.Join(domainDir, "fullchain.pem")
	keyPath := filepath.Join(domainDir, "privkey.pem")
	if err := writeFileAtomic(certPath, chainBuf.Bytes(), 0o644); err != nil {
		return nil, fmt.Errorf("write fullchain.pem: %w", err)
	}
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("write privkey.pem: %w", err)
	}

	leaf, err := x509.ParseCertificate(derChain[0])
	if err != nil {
		return nil, fmt.Errorf("parse issued leaf cert: %w", err)
	}
	issuer := leaf.Issuer.CommonName
	if issuer == "" && len(leaf.Issuer.Organization) > 0 {
		issuer = leaf.Issuer.Organization[0]
	}

	return &IssuedCert{
		Domain:    cleanDomain,
		CertPath:  certPath,
		KeyPath:   keyPath,
		Issuer:    issuer,
		NotBefore: leaf.NotBefore,
		NotAfter:  leaf.NotAfter,
		DaysLeft:  int(time.Until(leaf.NotAfter).Hours() / 24),
	}, nil
}

func (a *ACMEIssuer) CertPaths(domain string) (certPath, keyPath string, exists bool) {
	cleanDomain := strings.ToLower(strings.TrimSpace(domain))
	if cleanDomain == "" {
		return "", "", false
	}
	certPath = filepath.Join(a.CertsDir, cleanDomain, "fullchain.pem")
	keyPath = filepath.Join(a.CertsDir, cleanDomain, "privkey.pem")
	if st1, err1 := os.Stat(certPath); err1 == nil && !st1.IsDir() {
		if st2, err2 := os.Stat(keyPath); err2 == nil && !st2.IsDir() {
			return certPath, keyPath, true
		}
	}
	return certPath, keyPath, false
}

func (a *ACMEIssuer) NeedsRenewal(domain string) bool {
	certPath, keyPath, exists := a.CertPaths(domain)
	if !exists {
		return true
	}
	leaf, err := leafFromPair(certPath, keyPath, "", "")
	if err != nil || leaf == nil {
		return true
	}
	return time.Until(leaf.NotAfter) <= RenewalThreshold
}
