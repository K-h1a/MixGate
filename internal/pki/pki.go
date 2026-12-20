package pki

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strings"
	"time"

	"mixgate/internal/database"
)

const (
	SettingCACertPEM     = "pki_ca_cert_pem"
	SettingCAKeyPEM      = "pki_ca_key_pem"
	SettingServerCertPEM = "pki_server_cert_pem"
	SettingServerKeyPEM  = "pki_server_key_pem"
	DefaultRSAKeyBits    = 4096
)

type CA struct {
	Cert          *x509.Certificate
	Key           *rsa.PrivateKey
	CertPEM       []byte
	KeyPEM        []byte
	ServerCert    tls.Certificate
	ServerCertPEM []byte
	ServerKeyPEM  []byte
}

func EnsureCA(ctx context.Context, store *database.Store, extraHosts ...string) (*CA, error) {
	return EnsureCAWithBits(ctx, store, DefaultRSAKeyBits, extraHosts...)
}

func EnsureCAWithBits(ctx context.Context, store *database.Store, bits int, extraHosts ...string) (*CA, error) {
	caCertPEM, _, errCert := store.GetSetting(ctx, SettingCACertPEM)
	caKeyPEM, _, errKey := store.GetSetting(ctx, SettingCAKeyPEM)

	var ca *CA
	if errCert == nil && errKey == nil && caCertPEM != "" && caKeyPEM != "" {
		parsed, err := ParseCA([]byte(caCertPEM), []byte(caKeyPEM))
		if err != nil {
			return nil, fmt.Errorf("parse stored CA: %w", err)
		}
		ca = parsed
	} else {
		if errCert != nil && !errors.Is(errCert, database.ErrNotFound) {
			return nil, fmt.Errorf("load CA cert setting: %w", errCert)
		}
		if errKey != nil && !errors.Is(errKey, database.ErrNotFound) {
			return nil, fmt.Errorf("load CA key setting: %w", errKey)
		}
		generated, err := GenerateCA(bits)
		if err != nil {
			return nil, fmt.Errorf("generate root CA: %w", err)
		}
		if err := store.SetSetting(ctx, SettingCACertPEM, string(generated.CertPEM), false); err != nil {
			return nil, fmt.Errorf("persist CA cert: %w", err)
		}
		if err := store.SetSetting(ctx, SettingCAKeyPEM, string(generated.KeyPEM), true); err != nil {
			return nil, fmt.Errorf("persist CA key: %w", err)
		}
		ca = generated
	}

	srvCertPEM, _, errSC := store.GetSetting(ctx, SettingServerCertPEM)
	srvKeyPEM, _, errSK := store.GetSetting(ctx, SettingServerKeyPEM)
	if errSC == nil && errSK == nil && srvCertPEM != "" && srvKeyPEM != "" {
		pair, err := tls.X509KeyPair([]byte(srvCertPEM), []byte(srvKeyPEM))
		if err == nil {
			ca.ServerCert = pair
			ca.ServerCertPEM = []byte(srvCertPEM)
			ca.ServerKeyPEM = []byte(srvKeyPEM)
			return ca, nil
		}
	}

	certPEM, keyPEM, err := ca.IssueServerCert(bits, extraHosts...)
	if err != nil {
		return nil, fmt.Errorf("issue control server cert: %w", err)
	}
	if err := store.SetSetting(ctx, SettingServerCertPEM, string(certPEM), false); err != nil {
		return nil, fmt.Errorf("persist server cert: %w", err)
	}
	if err := store.SetSetting(ctx, SettingServerKeyPEM, string(keyPEM), true); err != nil {
		return nil, fmt.Errorf("persist server key: %w", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load issued server keypair: %w", err)
	}
	ca.ServerCert = pair
	ca.ServerCertPEM = certPEM
	ca.ServerKeyPEM = keyPEM
	return ca, nil
}

func GenerateCA(bits int) (*CA, error) {
	if bits < 2048 {
		bits = DefaultRSAKeyBits
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, fmt.Errorf("generate rsa key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"MixGate Control Plane"},
			CommonName:   "MixGate Root CA",
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return &CA{
		Cert:    cert,
		Key:     key,
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
	}, nil
}

func ParseCA(certPEM, keyPEM []byte) (*CA, error) {
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, errors.New("invalid CA certificate PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA cert: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, errors.New("invalid CA private key PEM")
	}
	key, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA key: %w", err)
	}
	return &CA{
		Cert:    cert,
		Key:     key,
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
	}, nil
}

func (c *CA) IssueServerCert(bits int, extraHosts ...string) ([]byte, []byte, error) {
	if bits < 2048 {
		bits = DefaultRSAKeyBits
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, nil, fmt.Errorf("generate server key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	dnsNames := []string{"localhost", "mixgate-master"}
	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	for _, h := range extraHosts {
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			ips = append(ips, ip)
		} else {
			dnsNames = append(dnsNames, h)
		}
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"MixGate Control Plane"},
			CommonName:   "mixgate-master",
		},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    now.AddDate(5, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    dnsNames,
		IPAddresses: ips,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.Cert, &key.PublicKey, c.Key)
	if err != nil {
		return nil, nil, fmt.Errorf("sign server cert: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return certPEM, keyPEM, nil
}

func (c *CA) SignAgentCSR(csrPEM []byte, nodeUUID string, ttl time.Duration) ([]byte, string, error) {
	return c.SignAgentCSRWithRole(csrPEM, nodeUUID, "node_mix", ttl)
}

func (c *CA) SignAgentCSRWithRole(csrPEM []byte, nodeUUID, role string, ttl time.Duration) ([]byte, string, error) {
	if nodeUUID == "" {
		return nil, "", errors.New("node UUID is required")
	}
	if role != "mixel" && role != "node_mix" {
		role = "node_mix"
	}
	block, _ := pem.Decode(csrPEM)
	if block == nil {
		return nil, "", errors.New("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, "", fmt.Errorf("parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, "", fmt.Errorf("invalid CSR signature: %w", err)
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, "", err
	}
	if ttl <= 0 {
		ttl = 365 * 24 * time.Hour
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization:       []string{"MixGate Node Agent"},
			OrganizationalUnit: []string{"role=" + role},
			CommonName:         nodeUUID,
		},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    now.Add(ttl),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.Cert, csr.PublicKey, c.Key)
	if err != nil {
		return nil, "", fmt.Errorf("sign agent cert: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	sum := sha256.Sum256(der)
	return certPEM, hex.EncodeToString(sum[:]), nil
}

func ExtractAgentRole(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	for _, ou := range cert.Subject.OrganizationalUnit {
		if ou == "role=mixel" {
			return "mixel"
		}
		if ou == "role=node_mix" {
			return "node_mix"
		}
	}
	return "node_mix"
}

func (c *CA) CertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(c.CertPEM)
	return pool
}

func (c *CA) ServerTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    c.CertPool(),
		Certificates: []tls.Certificate{c.ServerCert},
	}
}

func ClientTLSConfig(caPEM, certPEM, keyPEM []byte, serverName string) (*tls.Config, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load client keypair: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("invalid CA PEM bundle")
	}
	if serverName == "" {
		serverName = "mixgate-master"
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      pool,
		Certificates: []tls.Certificate{pair},
		ServerName:   serverName,
	}, nil
}

func GenerateClientKeyAndCSR(commonName string, bits int) ([]byte, []byte, error) {
	if bits < 2048 {
		bits = DefaultRSAKeyBits
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, nil, fmt.Errorf("generate client rsa key: %w", err)
	}
	tmpl := &x509.CertificateRequest{
		Subject: pkix.Name{
			Organization: []string{"MixGate Node Agent"},
			CommonName:   commonName,
		},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, nil, fmt.Errorf("create CSR: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	return keyPEM, csrPEM, nil
}

func GenerateSelfSignedTunnelCert(sni string) (certPEM string, keyPEM string, fingerprintHex string, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", "", fmt.Errorf("generate tunnel rsa key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return "", "", "", err
	}
	cn := strings.TrimSpace(sni)
	if cn == "" {
		cn = "cdn-edge.cloudflare-dns.com"
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", "", fmt.Errorf("create tunnel cert: %w", err)
	}
	cPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	sum := sha256.Sum256(der)
	return string(cPEM), string(kPEM), hex.EncodeToString(sum[:]), nil
}

func CertFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func IsLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(strings.Trim(host, "[]")))
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func ValidateEnrollURL(rawURL string) (*url.URL, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(rawURL), "/")
	if trimmed == "" {
		return nil, errors.New("master URL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("parse master URL: %w", err)
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("master URL must include a host")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		return u, nil
	case "http":
		if IsLoopbackHost(host) {
			return u, nil
		}
		return nil, errors.New("insecure http enrollment is forbidden for non-loopback hosts; use verified https")
	default:
		return nil, fmt.Errorf("unsupported master URL scheme %q (must be https)", u.Scheme)
	}
}

func BuildEnrollTLSConfig(caPEM []byte, caPinSHA256 string) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: false,
	}
	if len(caPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("invalid CA certificate PEM")
		}
		cfg.RootCAs = pool
	}
	pin := strings.ToLower(strings.TrimSpace(caPinSHA256))
	if pin != "" {
		pinBytes, err := hex.DecodeString(pin)
		if err != nil || len(pinBytes) != sha256.Size {
			return nil, errors.New("ca_pin must be a 64-character hex SHA-256 fingerprint")
		}
		cfg.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
			for _, raw := range rawCerts {
				sum := sha256.Sum256(raw)
				if subtle.ConstantTimeCompare(sum[:], pinBytes) == 1 {
					return nil
				}
			}
			for _, chain := range verifiedChains {
				for _, cert := range chain {
					sum := sha256.Sum256(cert.Raw)
					if subtle.ConstantTimeCompare(sum[:], pinBytes) == 1 {
						return nil
					}
				}
			}
			return errors.New("peer certificate does not match pinned SHA-256 fingerprint")
		}
	}
	return cfg, nil
}

func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}
	return n, nil
}
