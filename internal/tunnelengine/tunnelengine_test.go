package tunnelengine

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"mixgate/internal/agenthub"
	"mixgate/internal/pki"
)

func allocateFreeUDPPort(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("allocate free udp port: %v", err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
	_ = conn.Close()
	return port
}

func allocateFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free tcp port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func startUDPEchoServer(t *testing.T, port int) (int, func()) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port})
	if err != nil {
		t.Fatalf("start udp echo server on :%d: %v", port, err)
	}
	actualPort := conn.LocalAddr().(*net.UDPAddr).Port
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(buf[:n], addr)
		}
	}()
	return actualPort, func() {
		_ = conn.Close()
		<-done
	}
}

func startTCPEchoServer(t *testing.T) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start tcp echo server: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return port, func() {
		_ = ln.Close()
		<-done
	}
}

func verifyTCPRoundTrip(t *testing.T, listenPort int, payload []byte) {
	t.Helper()
	var lastErr error
	for attempt := 0; attempt < 15; attempt++ {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", listenPort), 1500*time.Millisecond)
		if err != nil {
			lastErr = err
			time.Sleep(80 * time.Millisecond)
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write(payload); err != nil {
			_ = conn.Close()
			lastErr = err
			time.Sleep(80 * time.Millisecond)
			continue
		}
		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, buf); err != nil {
			_ = conn.Close()
			lastErr = err
			time.Sleep(80 * time.Millisecond)
			continue
		}
		_ = conn.Close()
		if !bytes.Equal(buf, payload) {
			t.Fatalf("tcp echo mismatch: got %q want %q", string(buf), string(payload))
		}
		return
	}
	t.Fatalf("tcp round-trip via port %d failed: %v", listenPort, lastErr)
}

func verifyUDPRoundTrip(t *testing.T, listenPort int, payload []byte) {
	t.Helper()
	dst, err := net.ResolveUDPAddr("udp", fmt.Sprintf("127.0.0.1:%d", listenPort))
	if err != nil {
		t.Fatalf("resolve listen addr: %v", err)
	}
	client, err := net.DialUDP("udp", nil, dst)
	if err != nil {
		t.Fatalf("dial listen port %d: %v", listenPort, err)
	}
	defer client.Close()

	var lastErr error
	buf := make([]byte, 4096)
	for attempt := 0; attempt < 15; attempt++ {
		if _, err := client.Write(payload); err != nil {
			lastErr = err
			time.Sleep(80 * time.Millisecond)
			continue
		}
		_ = client.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, err := client.Read(buf)
		if err == nil {
			if !bytes.Equal(buf[:n], payload) {
				t.Fatalf("udp echo mismatch: got %q want %q", string(buf[:n]), string(payload))
			}
			return
		}
		lastErr = err
		time.Sleep(80 * time.Millisecond)
	}
	t.Fatalf("udp round-trip via port %d failed: %v", listenPort, lastErr)
}

func TestBackPackTransportsTCPAndUDPEndToEnd(t *testing.T) {
	tcpEchoPort, stopTCPEcho := startTCPEchoServer(t)
	defer stopTCPEcho()
	_, stopUDPEcho := startUDPEchoServer(t, tcpEchoPort)
	defer stopUDPEcho()

	modes := []struct {
		name    string
		mode    string
		preset  string
		udpOnly bool
	}{
		{name: "tcp_pool", mode: "tcp", preset: "balanced"},
		{name: "tcpmux_smux", mode: "tcpmux", preset: "turbo"},
		{name: "stealth_tls_pool", mode: "stealth", preset: "throughput"},
		{name: "ws_pool", mode: "ws", preset: "balanced"},
		{name: "wsmux_smux", mode: "wsmux", preset: "balanced"},
		{name: "wss_tls_pool", mode: "wss", preset: "balanced"},
		{name: "wssmux_tls_smux", mode: "wssmux", preset: "aggressive"},
		{name: "udp_raw_reverse", mode: "udp", preset: "balanced", udpOnly: true},
		{name: "udp_kcp_fec_smux", mode: "udp_kcp", preset: "balanced"},
		{name: "udp_quic_native", mode: "udp_quic", preset: "turbo"},
		{name: "direct_tcp_udp", mode: "direct", preset: "balanced"},
	}

	for idx, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			listenPort := allocateFreeTCPPort(t)
			var transportPort int
			if IsUDPCarrierMode(tc.mode) || tc.mode == "direct" {
				transportPort = allocateFreeUDPPort(t)
			} else {
				transportPort = allocateFreeTCPPort(t)
			}

			psk := fmt.Sprintf("backpack-psk-secret-key-0123456789-%d-%s", idx, tc.mode)
			iranMgr := NewManager(t.TempDir())
			foreignMgr := NewManager(t.TempDir())
			defer iranMgr.StopAll()
			defer foreignMgr.StopAll()

			proto := "both"
			carryTCP := true
			if tc.udpOnly {
				proto = "udp"
				carryTCP = false
			}

			certPEM, keyPEM, fp, certErr := pki.GenerateSelfSignedTunnelCert("cdn.example.com")
			if certErr != nil {
				t.Fatalf("GenerateSelfSignedTunnelCert: %v", certErr)
			}

			iranItem := agenthub.SyncTunnelItem{
				TunnelID:           int64(idx + 1),
				Name:               "tun-" + tc.name,
				Role:               "iran",
				Engine:             "native",
				Mode:               tc.mode,
				Protocol:           proto,
				CarryTCP:           carryTCP,
				CarryUDP:           true,
				Preset:             tc.preset,
				ListenPort:         listenPort,
				TargetHost:         "127.0.0.1",
				TargetPort:         tcpEchoPort,
				TransportPort:      transportPort,
				PeerHost:           "127.0.0.1",
				MTU:                1280,
				KeepaliveSec:       10,
				HeartbeatSec:       10,
				PSK:                psk,
				MuxConns:           2,
				ConnectionPool:     4,
				ChannelSize:        64,
				NoDelay:            true,
				TLSCertPEM:         certPEM,
				TLSKeyPEM:          keyPEM,
				TLSCertFingerprint: fp,
				SNI:                "cdn.example.com",
				Enabled:            true,
			}
			foreignItem := iranItem
			foreignItem.Role = "foreign"
			foreignItem.TLSCertPEM = ""
			foreignItem.TLSKeyPEM = ""

			if err := iranMgr.Reconcile([]agenthub.SyncTunnelItem{iranItem}); err != nil {
				t.Fatalf("iran reconcile: %v", err)
			}
			if err := foreignMgr.Reconcile([]agenthub.SyncTunnelItem{foreignItem}); err != nil {
				t.Fatalf("foreign reconcile: %v", err)
			}

			time.Sleep(220 * time.Millisecond)

			if carryTCP {
				tcpPayload := []byte("vless-reality-tcp-stream-payload-" + tc.name)
				verifyTCPRoundTrip(t, listenPort, tcpPayload)
			}

			udpPayload := []byte("wireguard-udp-datagram-payload-" + tc.name)
			verifyUDPRoundTrip(t, listenPort, udpPayload)

			iranMgr.ProbeNow(context.Background())
			tel := iranMgr.CollectTelemetry()
			if len(tel) != 1 {
				t.Fatalf("expected 1 telemetry entry, got %d", len(tel))
			}
			if tel[0].Status != "up" {
				t.Fatalf("expected tunnel status up for %s, got %s (loss=%.1f, err=%s)", tc.name, tel[0].Status, tel[0].PacketLoss, tel[0].LastError)
			}
			if tel[0].RxBytes == 0 || tel[0].TxBytes == 0 {
				t.Fatalf("expected non-zero rx/tx bytes for %s, got rx=%d tx=%d", tc.name, tel[0].RxBytes, tel[0].TxBytes)
			}

			linkRes := iranMgr.TestTunnel(context.Background(), iranItem.TunnelID, 3*time.Second)
			if !linkRes.Reachable || !linkRes.TargetPortOpen {
				t.Fatalf("expected link test reachable & target port open for %s, got %+v", tc.name, linkRes)
			}
			if len(linkRes.RequiredPorts) == 0 {
				t.Fatalf("expected required_ports in link test result for %s", tc.name)
			}
		})
	}
}

func TestDiagnosticsAndForeignDialErrorReporting(t *testing.T) {
	unusedPort := allocateFreeTCPPort(t)
	foreignMgr := NewManager(t.TempDir())
	defer foreignMgr.StopAll()

	err := foreignMgr.Reconcile([]agenthub.SyncTunnelItem{{
		TunnelID:      77,
		Name:          "broken-link",
		Role:          "foreign",
		Engine:        "native",
		Mode:          "tcpmux",
		Protocol:      "tcp",
		CarryTCP:      true,
		ListenPort:    26000,
		TargetPort:    443,
		TransportPort: unusedPort,
		PeerHost:      "127.0.0.1",
		PSK:           "diag-psk-123456",
		MuxConns:      1,
		DialTimeout:   1,
		Enabled:       true,
	}})
	if err != nil {
		t.Fatalf("foreign reconcile: %v", err)
	}
	time.Sleep(250 * time.Millisecond)

	tel := foreignMgr.CollectTelemetry()
	if len(tel) != 1 {
		t.Fatalf("expected 1 foreign telemetry entry, got %d", len(tel))
	}
	if tel[0].Role != "foreign" {
		t.Fatalf("expected role=foreign, got %q", tel[0].Role)
	}
	if !strings.Contains(strings.ToLower(tel[0].LastError), "connection refused") && !strings.Contains(strings.ToLower(tel[0].LastError), "dial") {
		t.Fatalf("expected human-readable foreign dial error, got %q", tel[0].LastError)
	}
}

func TestClassifyHealthAndStatePersistence(t *testing.T) {
	if got := ClassifyHealth(0, true); got != "up" {
		t.Fatalf("expected up, got %s", got)
	}
	if got := ClassifyHealth(19.9, true); got != "up" {
		t.Fatalf("expected up, got %s", got)
	}
	if got := ClassifyHealth(20.0, true); got != "degraded" {
		t.Fatalf("expected degraded, got %s", got)
	}
	if got := ClassifyHealth(60.0, true); got != "degraded" {
		t.Fatalf("expected degraded, got %s", got)
	}
	if got := ClassifyHealth(80.0, true); got != "down" {
		t.Fatalf("expected down, got %s", got)
	}
	if got := ClassifyHealth(0, false); got != "down" {
		t.Fatalf("expected down when unreachable, got %s", got)
	}

	dir := t.TempDir()
	mgr := NewManager(dir)
	defer mgr.StopAll()

	port := allocateFreeTCPPort(t)
	tp := allocateFreeTCPPort(t)
	payload := agenthub.SyncTunnelsPayload{
		NodeID:  1,
		Version: 12345,
		Tunnels: []agenthub.SyncTunnelItem{
			{
				TunnelID:      99,
				Name:          "persisted-tcpmux",
				Role:          "iran",
				Engine:        "native",
				Mode:          "tcpmux",
				Protocol:      "tcp",
				CarryTCP:      true,
				CarryUDP:      false,
				Preset:        "balanced",
				ListenPort:    port,
				TargetPort:    443,
				TransportPort: tp,
				PeerHost:      "127.0.0.1",
				MTU:           1280,
				PSK:           "persisted-psk-0123456789",
				Enabled:       true,
			},
		},
	}
	if err := mgr.PersistState(payload); err != nil {
		t.Fatalf("persist state: %v", err)
	}
	if err := mgr.LoadPersistedState(); err != nil {
		t.Fatalf("load persisted state: %v", err)
	}
	if mgr.ActiveCount() != 1 {
		t.Fatalf("expected 1 active tunnel after reload, got %d", mgr.ActiveCount())
	}
}
