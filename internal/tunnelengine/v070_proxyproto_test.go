package tunnelengine

import (
	"bufio"
	"context"
	"io"
	"net"
	"testing"
	"time"

	proxyproto "github.com/pires/go-proxyproto"

	"mixgate/internal/agenthub"
)

func TestNativeTunnelProxyProtocolV2AndV1(t *testing.T) {
	for _, ver := range []int{2, 1} {
		backendLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen backend: %v", err)
		}
		backendPort := backendLn.Addr().(*net.TCPAddr).Port

		receivedCh := make(chan string, 1)
		go func() {
			defer backendLn.Close()
			c, aErr := backendLn.Accept()
			if aErr != nil {
				return
			}
			defer c.Close()
			br := bufio.NewReader(c)
			hdr, pErr := proxyproto.Read(br)
			if pErr != nil {
				receivedCh <- "ERR:" + pErr.Error()
				return
			}
			buf := make([]byte, 5)
			_, _ = io.ReadFull(br, buf)
			receivedCh <- hdr.SourceAddr.String() + "|" + string(buf)
		}()

		listenLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("pick listen port: %v", err)
		}
		listenPort := listenLn.Addr().(*net.TCPAddr).Port
		_ = listenLn.Close()

		ctx, cancel := context.WithCancel(context.Background())
		stats := newTunnelRuntimeStats()
		stats.setError("stale startup error")
		runner, err := startDirectTunnel(ctx, agenthub.SyncTunnelItem{
			TunnelID:             100 + int64(ver),
			Name:                 "pp-direct",
			Role:                 "iran",
			Engine:               "native",
			Mode:                 "direct",
			Protocol:             "tcp",
			CarryTCP:             true,
			ListenPort:           listenPort,
			TargetPort:           backendPort,
			PeerHost:             "127.0.0.1",
			SendProxyProtocol:    true,
			ProxyProtocolVersion: ver,
			Enabled:              true,
		}, stats)
		if err != nil {
			cancel()
			t.Fatalf("start direct tunnel v%d: %v", ver, err)
		}

		client, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", listenLn.Addr().String()[10:]), 2*time.Second)
		if err != nil {
			runner.Stop()
			cancel()
			t.Fatalf("dial tunnel v%d: %v", ver, err)
		}
		clientLocal := client.LocalAddr().String()
		_, _ = client.Write([]byte("HELLO"))
		_ = client.Close()

		select {
		case got := <-receivedCh:
			want := clientLocal + "|HELLO"
			if got != want {
				t.Fatalf("proxyproto v%d mismatch: got %q want %q", ver, got, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for proxyproto v%d payload", ver)
		}

		snap := stats.snapshot(agenthub.SyncTunnelItem{TunnelID: 100 + int64(ver), Role: "iran"})
		if snap.LastError != "" {
			t.Fatalf("expected stale error cleared after forwarding traffic, got %q", snap.LastError)
		}
		runner.Stop()
		cancel()
	}
}

func TestCheckLocalTargetPortWithProxyProtocol(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	hdrCh := make(chan byte, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		hdr, pErr := proxyproto.Read(bufio.NewReader(c))
		if pErr == nil && hdr != nil {
			hdrCh <- hdr.Version
		}
	}()

	open, errMsg := checkLocalTargetPort(ln.Addr().String(), true, false, true, 2)
	if !open || errMsg != "" {
		t.Fatalf("expected target open with no error, got open=%v err=%q", open, errMsg)
	}
	select {
	case v := <-hdrCh:
		if v != 2 {
			t.Fatalf("expected proxy protocol v2 header, got v%d", v)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected proxy protocol header on health probe")
	}
}
