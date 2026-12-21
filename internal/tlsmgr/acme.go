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
	DirectoryURL string
	CertsDir     string
	WebrootDir   string
	HTTPClient   *http.Client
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

	challengeDir := filepath.Join(a.WebrootDir, ".well-known", "acme-challenge")
	if err := os.MkdirAll(challengeDir, 0o755); err != nil {
		return nil, fmt.Errorf("create acme challenge dir: %w", err)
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

		tokenFile := filepath.Join(challengeDir, filepath.Base(httpChal.Token))
		if wErr := writeFileAtomic(tokenFile, []byte(keyAuth), 0o644); wErr != nil {
			return nil, fmt.Errorf("write acme challenge token: %w", wErr)
		}
		defer os.Remove(tokenFile)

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
