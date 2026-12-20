package tunnelengine

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"mixgate/internal/agenthub"
	"mixgate/internal/pki"
)

func TestTunnelDialersTLSPinningWSSReverseAndQUIC(t *testing.T) {
	certPEM, keyPEM, validFP, err := pki.GenerateSelfSignedTunnelCert("cdn.example.com")
	if err != nil {
		t.Fatalf("GenerateSelfSignedTunnelCert: %v", err)
	}
	_, _, wrongFP, err := pki.GenerateSelfSignedTunnelCert("mitm.example.com")
	if err != nil {
		t.Fatalf("GenerateSelfSignedTunnelCert mitm: %v", err)
	}

	t.Run("ws_conn", func(t *testing.T) {
		port := allocateFreeTCPPort(t)
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		ln, err := listenWebSocketWithTLS(addr, "/ws-pin", true, certPEM, keyPEM, "", "", "cdn.example.com")
		if err != nil {
			t.Fatalf("listenWebSocketWithTLS: %v", err)
		}
		defer ln.Close()
		go func() {
			for {
				c, aErr := ln.Accept()
				if aErr != nil {
					return
				}
				_ = c.Close()
			}
		}()

		if _, err := dialWebSocketWithTLSConfig(context.Background(), addr, "/ws-pin", true, "cdn.example.com", nil); err == nil {
			t.Fatal("expected nil TLS config to be rejected for wss dialer")
		}

		if _, err := BuildTunnelClientTLSConfig(agenthub.SyncTunnelItem{Mode: "wss", SNI: "cdn.example.com"}, []string{"http/1.1"}); err == nil {
			t.Fatal("expected empty tls_cert_fingerprint to be rejected")
		}

		badCfg, err := BuildTunnelClientTLSConfig(agenthub.SyncTunnelItem{
			Mode:               "wss",
			SNI:                "cdn.example.com",
			TLSCertFingerprint: wrongFP,
		}, []string{"http/1.1"})
		if err != nil {
			t.Fatalf("BuildTunnelClientTLSConfig bad: %v", err)
		}
		if c, err := dialWebSocketWithTLSConfig(context.Background(), addr, "/ws-pin", true, "cdn.example.com", badCfg); err == nil {
			_ = c.Close()
			t.Fatal("expected mismatched fingerprint (MITM) to fail wss dial")
		}

		goodCfg, err := BuildTunnelClientTLSConfig(agenthub.SyncTunnelItem{
			Mode:               "wss",
			SNI:                "cdn.example.com",
			TLSCertFingerprint: validFP,
		}, []string{"http/1.1"})
		if err != nil {
			t.Fatalf("BuildTunnelClientTLSConfig good: %v", err)
		}
		conn, err := dialWebSocketWithTLSConfig(context.Background(), addr, "/ws-pin", true, "cdn.example.com", goodCfg)
		if err != nil {
			t.Fatalf("expected valid pinned fingerprint to succeed for wss: %v", err)
		}
		_ = conn.Close()
	})

	t.Run("reverse_stealth_tls", func(t *testing.T) {
		srvTLS, err := loadOrGenerateTLSConfigWithPEM(certPEM, keyPEM, "", "", "cdn.example.com", nil)
		if err != nil {
			t.Fatalf("loadOrGenerateTLSConfigWithPEM: %v", err)
		}
		baseLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		ln := tls.NewListener(baseLn, srvTLS)
		defer ln.Close()
		go func() {
			for {
				c, aErr := ln.Accept()
				if aErr != nil {
					return
				}
				_ = c.(*tls.Conn).Handshake()
				_ = c.Close()
			}
		}()

		port := baseLn.Addr().(*net.TCPAddr).Port
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		mkRunner := func(fp string) *reverseRunner {
			cfg := agenthub.SyncTunnelItem{
				Mode:               "stealth",
				PeerHost:           "127.0.0.1",
				TransportPort:      port,
				SNI:                "cdn.example.com",
				TLSCertFingerprint: fp,
			}
			return &reverseRunner{
				cfg:    cfg,
				preset: ResolvePreset(cfg),
				ctx:    ctx,
			}
		}

		if c, _, err := mkRunner("").dialCarrierForMode("stealth", port); err == nil {
			_ = c.Close()
			t.Fatal("expected missing fingerprint to fail reverse stealth dial")
		}
		if c, _, err := mkRunner(wrongFP).dialCarrierForMode("stealth", port); err == nil {
			_ = c.Close()
			t.Fatal("expected mismatched fingerprint (MITM) to fail reverse stealth dial")
		}
		c, _, err := mkRunner(validFP).dialCarrierForMode("stealth", port)
		if err != nil {
			t.Fatalf("expected valid pinned fingerprint to succeed for reverse stealth dial: %v", err)
		}
		_ = c.Close()
	})

	t.Run("quic_transport", func(t *testing.T) {
		srvTLS, err := loadOrGenerateTLSConfigWithPEM(certPEM, keyPEM, "", "", "cdn.example.com", []string{quicALPN})
		if err != nil {
			t.Fatalf("loadOrGenerateTLSConfigWithPEM quic: %v", err)
		}
		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Fatalf("listen udp: %v", err)
		}
		defer udpConn.Close()
		qln, err := quic.Listen(udpConn, srvTLS, &quic.Config{})
		if err != nil {
			t.Fatalf("quic.Listen: %v", err)
		}
		defer qln.Close()
		go func() {
			for {
				c, aErr := qln.Accept(context.Background())
				if aErr != nil {
					return
				}
				_ = c.CloseWithError(0, "done")
			}
		}()

		target := udpConn.LocalAddr().String()
		if _, err := BuildTunnelClientTLSConfig(agenthub.SyncTunnelItem{Mode: "udp_quic"}, []string{quicALPN}); err == nil {
			t.Fatal("expected empty fingerprint to fail QUIC TLS config")
		}

		badCfg, err := BuildTunnelClientTLSConfig(agenthub.SyncTunnelItem{
			Mode:               "udp_quic",
			SNI:                "cdn.example.com",
			TLSCertFingerprint: wrongFP,
		}, []string{quicALPN})
		if err != nil {
			t.Fatalf("BuildTunnelClientTLSConfig quic bad: %v", err)
		}
		dCtx1, c1 := context.WithTimeout(context.Background(), 2*time.Second)
		defer c1()
		if qc, err := quic.DialAddr(dCtx1, target, badCfg, &quic.Config{}); err == nil {
			_ = qc.CloseWithError(0, "unexpected")
			t.Fatal("expected mismatched fingerprint (MITM) to fail QUIC dial")
		}

		goodCfg, err := BuildTunnelClientTLSConfig(agenthub.SyncTunnelItem{
			Mode:               "udp_quic",
			SNI:                "cdn.example.com",
			TLSCertFingerprint: validFP,
		}, []string{quicALPN})
		if err != nil {
			t.Fatalf("BuildTunnelClientTLSConfig quic good: %v", err)
		}
		dCtx2, c2 := context.WithTimeout(context.Background(), 3*time.Second)
		defer c2()
		qc, err := quic.DialAddr(dCtx2, target, goodCfg, &quic.Config{})
		if err != nil {
			t.Fatalf("expected valid pinned fingerprint to succeed for QUIC dial: %v", err)
		}
		_ = qc.CloseWithError(0, "ok")
	})
}
