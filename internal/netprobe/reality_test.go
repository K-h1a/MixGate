package netprobe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func generateTestTLSConfig(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "reality.test.local",
			Organization: []string{"MixGate Test CA"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"reality.test.local", "alt.test.local"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	serverCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
	return serverCfg, pool
}

func TestProbeRealityLocalTLS13AndH2(t *testing.T) {
	serverTLS, pool := generateTestTLSConfig(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatalf("listen tls: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()

	res := ProbeRealityTarget(context.Background(), ln.Addr().String(), ProbeOptions{
		Timeout:    2 * time.Second,
		RootCAs:    pool,
		ServerName: "reality.test.local",
	})
	if !res.Reachable {
		t.Fatalf("expected reachable=true, got error: %s", res.Error)
	}
	if !res.TLS13 {
		t.Fatalf("expected tls13=true")
	}
	if !res.H2 {
		t.Fatalf("expected h2=true")
	}
	if res.PingMs < 1 {
		t.Fatalf("expected ping_ms >= 1, got %d", res.PingMs)
	}
	if res.CertIssuer != "reality.test.local" {
		t.Fatalf("expected cert issuer reality.test.local, got %q", res.CertIssuer)
	}
	if len(res.SANDomains) != 2 {
		t.Fatalf("expected 2 SAN domains, got %v", res.SANDomains)
	}
}

func TestProbeRealityProxyProtocolV1(t *testing.T) {
	serverTLS, pool := generateTestTLSConfig(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()

	headerCh := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		headerCh <- line
		tlsConn := tls.Server(&bufferedConn{Conn: conn, r: br}, serverTLS)
		_ = tlsConn.Handshake()
	}()

	res := ProbeRealityTarget(context.Background(), ln.Addr().String(), ProbeOptions{
		Xver:       1,
		Timeout:    2 * time.Second,
		RootCAs:    pool,
		ServerName: "reality.test.local",
	})
	if !res.Reachable || !res.TLS13 || !res.H2 {
		t.Fatalf("expected reachable TLS1.3+H2 with PROXY v1, got %+v", res)
	}
	hdr := <-headerCh
	if !strings.HasPrefix(hdr, "PROXY TCP4 127.0.0.1 127.0.0.1 ") || !strings.HasSuffix(hdr, "\r\n") {
		t.Fatalf("unexpected PROXY v1 header: %q", hdr)
	}
}

func TestProbeRealityProxyProtocolV2(t *testing.T) {
	serverTLS, pool := generateTestTLSConfig(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()

	hdrErrCh := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		hdr := make([]byte, 28)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			hdrErrCh <- err
			return
		}
		sig := []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}
		if !bytes.Equal(hdr[:12], sig) || hdr[12] != 0x21 || hdr[13] != 0x11 || binary.BigEndian.Uint16(hdr[14:16]) != 12 {
			hdrErrCh <- io.ErrUnexpectedEOF
			return
		}
		hdrErrCh <- nil
		tlsConn := tls.Server(conn, serverTLS)
		_ = tlsConn.Handshake()
	}()

	res := ProbeRealityTarget(context.Background(), ln.Addr().String(), ProbeOptions{
		Xver:       2,
		Timeout:    2 * time.Second,
		RootCAs:    pool,
		ServerName: "reality.test.local",
	})
	if err := <-hdrErrCh; err != nil {
		t.Fatalf("invalid PROXY v2 header: %v", err)
	}
	if !res.Reachable || !res.TLS13 || !res.H2 {
		t.Fatalf("expected reachable TLS1.3+H2 with PROXY v2, got %+v", res)
	}
}

func TestSortProbeResultsOrder(t *testing.T) {
	list := []RealityProbeResult{
		{Domain: "offline.example", Reachable: false, PingMs: 0},
		{Domain: "slow.example", Reachable: true, TLS13: true, H2: true, PingMs: 140},
		{Domain: "no-h2.example", Reachable: true, TLS13: true, H2: false, PingMs: 20},
		{Domain: "fast.example", Reachable: true, TLS13: true, H2: true, PingMs: 32},
	}
	SortProbeResults(list)
	if list[0].Domain != "fast.example" || list[1].Domain != "slow.example" || list[2].Domain != "no-h2.example" || list[3].Domain != "offline.example" {
		t.Fatalf("unexpected sort order: %+v", list)
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}
