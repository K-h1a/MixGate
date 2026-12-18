package tunnelengine

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"mixgate/internal/agenthub"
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

func startUDPEchoServer(t *testing.T) (int, func()) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("start udp echo server: %v", err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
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
	return port, func() {
		_ = conn.Close()
		<-done
	}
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
	for attempt := 0; attempt < 8; attempt++ {
		if _, err := client.Write(payload); err != nil {
			lastErr = err
			time.Sleep(80 * time.Millisecond)
			continue
		}
		_ = client.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		n, err := client.Read(buf)
		if err == nil {
			if !bytes.Equal(buf[:n], payload) {
				t.Fatalf("echo payload mismatch: got %q want %q", string(buf[:n]), string(payload))
			}
			return
		}
		lastErr = err
		time.Sleep(80 * time.Millisecond)
	}
	t.Fatalf("round-trip via port %d failed: %v", listenPort, lastErr)
}

func TestAllFourTunnelModesEndToEndAndHealthProbe(t *testing.T) {
	echoPort, stopEcho := startUDPEchoServer(t)
	defer stopEcho()

	modes := []struct {
		name    string
		mode    string
		obfsTLS bool
	}{
		{name: "udp_direct", mode: "udp_direct", obfsTLS: false},
		{name: "udp_reverse", mode: "udp_reverse", obfsTLS: false},
		{name: "tcp_mux_plain", mode: "tcp_mux", obfsTLS: false},
		{name: "tcp_mux_tls", mode: "tcp_mux", obfsTLS: true},
		{name: "faketcp", mode: "faketcp", obfsTLS: false},
	}

	for idx, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			listenPort := allocateFreeUDPPort(t)
			var transportPort int
			if tc.mode == "udp_direct" || tc.mode == "udp_reverse" {
				transportPort = allocateFreeUDPPort(t)
			} else {
				transportPort = allocateFreeTCPPort(t)
			}

			psk := fmt.Sprintf("test-psk-secret-key-%d-%s", idx, tc.mode)
			iranMgr := NewManager(t.TempDir())
			foreignMgr := NewManager(t.TempDir())
			defer iranMgr.StopAll()
			defer foreignMgr.StopAll()

			iranItem := agenthub.SyncTunnelItem{
				TunnelID:      int64(idx + 1),
				Name:          "tun-" + tc.name,
				Role:          "iran",
				Mode:          tc.mode,
				Protocol:      "udp",
				ListenPort:    listenPort,
				TargetPort:    echoPort,
				TransportPort: transportPort,
				PeerHost:      "127.0.0.1",
				MTU:           1280,
				KeepaliveSec:  10,
				PSK:           psk,
				MuxConns:      2,
				ObfsTLS:       tc.obfsTLS,
				Enabled:       true,
			}
			foreignItem := iranItem
			foreignItem.Role = "foreign"

			if tc.mode == "udp_reverse" {
				if err := iranMgr.Reconcile([]agenthub.SyncTunnelItem{iranItem}); err != nil {
					t.Fatalf("iran reconcile: %v", err)
				}
				if err := foreignMgr.Reconcile([]agenthub.SyncTunnelItem{foreignItem}); err != nil {
					t.Fatalf("foreign reconcile: %v", err)
				}
			} else {
				if err := foreignMgr.Reconcile([]agenthub.SyncTunnelItem{foreignItem}); err != nil {
					t.Fatalf("foreign reconcile: %v", err)
				}
				if err := iranMgr.Reconcile([]agenthub.SyncTunnelItem{iranItem}); err != nil {
					t.Fatalf("iran reconcile: %v", err)
				}
			}

			time.Sleep(150 * time.Millisecond)

			payload := []byte("mixgate-phase4-payload-" + tc.name)
			verifyUDPRoundTrip(t, listenPort, payload)

			iranMgr.ProbeNow(context.Background())
			tel := iranMgr.CollectTelemetry()
			if len(tel) != 1 {
				t.Fatalf("expected 1 telemetry entry, got %d", len(tel))
			}
			if tel[0].Status != "up" {
				t.Fatalf("expected tunnel status up for %s, got %s (loss=%.1f, err=%s)", tc.name, tel[0].Status, tel[0].PacketLoss, tel[0].LastError)
			}
			if tel[0].PacketLoss >= 20.0 {
				t.Fatalf("expected low packet loss, got %.1f", tel[0].PacketLoss)
			}
			if tel[0].RxBytes == 0 || tel[0].TxBytes == 0 {
				t.Fatalf("expected non-zero rx/tx bytes, got rx=%d tx=%d", tel[0].RxBytes, tel[0].TxBytes)
			}
		})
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

	port := allocateFreeUDPPort(t)
	payload := agenthub.SyncTunnelsPayload{
		NodeID:  1,
		Version: 12345,
		Tunnels: []agenthub.SyncTunnelItem{
			{
				TunnelID:   99,
				Name:       "persisted-direct",
				Role:       "iran",
				Mode:       "udp_direct",
				Protocol:   "udp",
				ListenPort: port,
				TargetPort: 51820,
				PeerHost:   "127.0.0.1",
				MTU:        1340,
				Enabled:    true,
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
