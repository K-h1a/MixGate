package tunnelengine

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"

	"mixgate/internal/agenthub"
)

type PresetParams struct {
	ConnectionPool int
	ChannelSize    int
	MuxConns       int
	NoDelay        bool
	HeartbeatSec   int
	MTU            int
	SockBufBytes   int
}

func NormalizeEngine(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "backhaul":
		return "backhaul"
	case "rathole":
		return "rathole"
	case "gost", "gost3", "gostv3":
		return "gost"
	default:
		return "native"
	}
}

func NormalizeMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "tcp":
		return "tcp"
	case "tcpmux", "tcp_mux", "faketcp":
		return "tcpmux"
	case "ws":
		return "ws"
	case "wss":
		return "wss"
	case "wsmux":
		return "wsmux"
	case "wssmux":
		return "wssmux"
	case "stealth":
		return "stealth"
	case "udp":
		return "udp"
	case "udp_kcp", "kcp", "udp_reverse":
		return "udp_kcp"
	case "udp_quic", "quic":
		return "udp_quic"
	case "icmp":
		return "icmp"
	case "direct", "udp_direct":
		return "direct"
	case "noise", "tls", "websocket",
		"relay+tcp", "relay+tls", "relay+ws", "relay+wss", "relay+mwss",
		"relay+kcp", "relay+quic", "relay+grpc", "relay+h2":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "tcpmux"
	}
}

func IsMuxMode(mode string) bool {
	switch NormalizeMode(mode) {
	case "tcpmux", "wsmux", "wssmux", "udp_kcp":
		return true
	default:
		return false
	}
}

func IsUDPCarrierMode(mode string) bool {
	switch NormalizeMode(mode) {
	case "udp", "udp_kcp", "udp_quic", "relay+kcp", "relay+quic":
		return true
	default:
		return false
	}
}

func EffectiveCarryFlags(cfg agenthub.SyncTunnelItem) (carryTCP bool, carryUDP bool) {
	if cfg.CarryTCP || cfg.CarryUDP {
		return cfg.CarryTCP, cfg.CarryUDP
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Protocol)) {
	case "udp":
		return false, true
	case "both":
		return true, true
	case "tcp":
		return true, false
	default:
		return true, false
	}
}

func ResolvePreset(cfg agenthub.SyncTunnelItem) PresetParams {
	p := PresetParams{
		ConnectionPool: 4,
		ChannelSize:    256,
		MuxConns:       2,
		NoDelay:        true,
		HeartbeatSec:   20,
		MTU:            1280,
		SockBufBytes:   512 * 1024,
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Preset)) {
	case "turbo":
		p.ConnectionPool = 8
		p.ChannelSize = 512
		p.MuxConns = 4
		p.NoDelay = true
		p.HeartbeatSec = 10
		p.MTU = 1280
		p.SockBufBytes = 1 << 20
	case "aggressive":
		p.ConnectionPool = 16
		p.ChannelSize = 1024
		p.MuxConns = 6
		p.NoDelay = true
		p.HeartbeatSec = 8
		p.MTU = 1240
		p.SockBufBytes = 2 << 20
	case "throughput":
		p.ConnectionPool = 8
		p.ChannelSize = 1024
		p.MuxConns = 4
		p.NoDelay = false
		p.HeartbeatSec = 25
		p.MTU = 1400
		p.SockBufBytes = 4 << 20
	}

	if cfg.ConnectionPool > 0 {
		p.ConnectionPool = clampInt(cfg.ConnectionPool, 1, 64)
	}
	if cfg.ChannelSize > 0 {
		p.ChannelSize = clampInt(cfg.ChannelSize, 16, 4096)
	}
	if cfg.MuxConns > 0 {
		p.MuxConns = clampInt(cfg.MuxConns, 1, 16)
	}
	if cfg.HeartbeatSec > 0 {
		p.HeartbeatSec = clampInt(cfg.HeartbeatSec, 3, 120)
	} else if cfg.KeepaliveSec > 0 {
		p.HeartbeatSec = clampInt(cfg.KeepaliveSec, 5, 120)
	}
	if cfg.MTU >= 576 && cfg.MTU <= 1500 {
		p.MTU = cfg.MTU
	}
	return p
}

func clampInt(v, minV, maxV int) int {
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}

func resolveTargetHost(cfg agenthub.SyncTunnelItem) string {
	h := strings.TrimSpace(cfg.TargetHost)
	if h == "" || h == "0.0.0.0" || h == "::" {
		return "127.0.0.1"
	}
	return h
}

func resolvePeerHost(raw string) (string, error) {
	h := strings.TrimSpace(raw)
	if h == "" {
		return "", fmt.Errorf("peer host is empty; check server IP/domain on Master")
	}
	if hostOnly, _, err := net.SplitHostPort(h); err == nil && hostOnly != "" {
		h = hostOnly
	}
	return strings.Trim(h, "[]"), nil
}

func resolveWSPath(cfg agenthub.SyncTunnelItem) string {
	p := strings.TrimSpace(cfg.WSPath)
	if p != "" {
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		return p
	}
	sum := sha256.Sum256([]byte("mixgate-ws-path:" + cfg.PSK))
	return "/ws/" + hex.EncodeToString(sum[:6])
}

func FormatDialError(proto, target string, err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "i/o timeout") || strings.Contains(lower, "deadline exceeded"):
		return fmt.Sprintf("dial %s %s: i/o timeout (check Iran firewall on transport port)", proto, target)
	case strings.Contains(lower, "connection refused"):
		return fmt.Sprintf("dial %s %s: connection refused (mixel port not listening)", proto, target)
	case strings.Contains(lower, "invalid tunnel auth") || strings.Contains(lower, "hmac"):
		return "authentication token mismatch"
	case strings.Contains(lower, "no route to host") || strings.Contains(lower, "network is unreachable"):
		return fmt.Sprintf("dial %s %s: network unreachable (verify Iran server public IP)", proto, target)
	default:
		return fmt.Sprintf("dial %s %s: %s", proto, target, msg)
	}
}

func computeHMAC(psk string, parts ...[]byte) []byte {
	mac := hmac.New(sha256.New, []byte(psk))
	for _, p := range parts {
		mac.Write(p)
	}
	return mac.Sum(nil)
}

func verifyHMAC(psk string, expected []byte, parts ...[]byte) bool {
	actual := computeHMAC(psk, parts...)
	return hmac.Equal(actual, expected)
}

func tuneTCPConn(conn net.Conn, noDelay bool, bufBytes int) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetNoDelay(noDelay)
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(20 * time.Second)
	if bufBytes > 0 {
		_ = tc.SetReadBuffer(bufBytes)
		_ = tc.SetWriteBuffer(bufBytes)
	}
}

func tuneUDPSocket(conn *net.UDPConn, bufBytes int) {
	if conn == nil {
		return
	}
	if bufBytes <= 0 {
		bufBytes = 4 << 20
	}
	_ = conn.SetReadBuffer(bufBytes)
	_ = conn.SetWriteBuffer(bufBytes)
}

func generateEphemeralTLSConfig() (*tls.Config, error) {
	return generateEphemeralTLSConfigWithALPN(nil, "")
}

func generateEphemeralTLSConfigWithALPN(alpn []string, sni string) (*tls.Config, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		return nil, err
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
		return nil, err
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
	if len(alpn) > 0 {
		cfg.NextProtos = alpn
	}
	return cfg, nil
}

func loadOrGenerateTLSConfig(certPath, keyPath, sni string, alpn []string) (*tls.Config, error) {
	return loadOrGenerateTLSConfigWithPEM("", "", certPath, keyPath, sni, alpn)
}

func loadOrGenerateTLSConfigWithPEM(certPEM, keyPEM, certPath, keyPath, sni string, alpn []string) (*tls.Config, error) {
	if strings.TrimSpace(certPEM) != "" && strings.TrimSpace(keyPEM) != "" {
		cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
		if err == nil {
			cfg := &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{cert},
			}
			if len(alpn) > 0 {
				cfg.NextProtos = alpn
			}
			return cfg, nil
		}
	}
	if strings.TrimSpace(certPath) != "" && strings.TrimSpace(keyPath) != "" {
		cert, err := tls.LoadX509KeyPair(strings.TrimSpace(certPath), strings.TrimSpace(keyPath))
		if err == nil {
			cfg := &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{cert},
			}
			if len(alpn) > 0 {
				cfg.NextProtos = alpn
			}
			return cfg, nil
		}
	}
	return generateEphemeralTLSConfigWithALPN(alpn, sni)
}

func BuildTunnelClientTLSConfig(cfg agenthub.SyncTunnelItem, alpn []string) (*tls.Config, error) {
	sni := strings.TrimSpace(cfg.SNI)
	fp := strings.ToLower(strings.TrimSpace(cfg.TLSCertFingerprint))
	if fp == "" {
		fp = strings.ToLower(strings.TrimSpace(cfg.PeerFingerprint))
	}

	if fp != "" {
		expectedBytes, err := hex.DecodeString(fp)
		if err != nil || len(expectedBytes) != sha256.Size {
			return nil, errors.New("invalid tunnel tls_cert_fingerprint: must be 64 hex chars")
		}
		if sni == "" {
			sni = "cdn-edge.cloudflare-dns.com"
		}
		tcfg := &tls.Config{
			MinVersion:         tls.VersionTLS13,
			ServerName:         sni,
			NextProtos:         alpn,
			InsecureSkipVerify: true,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return errors.New("peer presented no TLS certificate")
				}
				sum := sha256.Sum256(rawCerts[0])
				if subtle.ConstantTimeCompare(sum[:], expectedBytes) != 1 {
					return errors.New("peer TLS certificate fingerprint mismatch")
				}
				return nil
			},
		}
		return tcfg, nil
	}

	if strings.TrimSpace(cfg.TLSCertPath) != "" && sni != "" {
		return &tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: false,
			ServerName:         sni,
			NextProtos:         alpn,
		}, nil
	}

	return nil, errors.New("tunnel TLS peer verification failed: tls_cert_fingerprint is required when CA-verified SNI is not configured")
}
