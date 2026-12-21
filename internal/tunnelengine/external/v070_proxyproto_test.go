package external

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	proxyproto "github.com/pires/go-proxyproto"

	"mixgate/internal/agenthub"
)

func TestExternalEnginesProxyProtocolConfigs(t *testing.T) {
	bhTOML, err := GenerateBackhaulTOML(agenthub.SyncTunnelItem{
		TunnelID:          1,
		Name:              "bh-pp",
		Role:              "iran",
		Engine:            "backhaul",
		Mode:              "tcpmux",
		ListenPort:        8443,
		TargetPort:        443,
		TransportPort:     9443,
		PSK:               "secret",
		SendProxyProtocol: true,
	}, 0, "", "")
	if err != nil {
		t.Fatalf("GenerateBackhaulTOML: %v", err)
	}
	if !strings.Contains(bhTOML, "proxy_protocol = true") {
		t.Fatalf("expected proxy_protocol = true in backhaul TOML:\n%s", bhTOML)
	}

	gostYAML, err := GenerateGOSTYAML(agenthub.SyncTunnelItem{
		TunnelID:             2,
		Name:                 "gost-pp",
		Role:                 "foreign",
		Engine:               "gost",
		Mode:                 "relay+wss",
		CarryTCP:             true,
		ListenPort:           8443,
		TargetPort:           443,
		TransportPort:        9443,
		PeerHost:             "1.2.3.4",
		PSK:                  "secret",
		SendProxyProtocol:    true,
		ProxyProtocolVersion: 2,
	}, 0)
	if err != nil {
		t.Fatalf("GenerateGOSTYAML: %v", err)
	}
	if !strings.Contains(gostYAML, "proxyProtocol: 2") {
		t.Fatalf("expected proxyProtocol: 2 in GOST YAML:\n%s", gostYAML)
	}

	rhTOML, err := GenerateRatholeTOMLWithBindAddr(agenthub.SyncTunnelItem{
		TunnelID:          3,
		Name:              "rh-pp",
		Role:              "iran",
		Engine:            "rathole",
		Mode:              "tcp",
		CarryTCP:          true,
		ListenPort:        8443,
		TransportPort:     9443,
		PSK:               "secret",
		SendProxyProtocol: true,
	}, "", "", "127.0.0.1:41234")
	if err != nil {
		t.Fatalf("GenerateRatholeTOMLWithBindAddr: %v", err)
	}
	if !strings.Contains(rhTOML, `bind_addr = "127.0.0.1:41234"`) {
		t.Fatalf("expected loopback bind_addr override in Rathole TOML:\n%s", rhTOML)
	}
}

func TestRatholeProxyProtoShim(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	defer backend.Close()

	gotCh := make(chan string, 1)
	go func() {
		c, aErr := backend.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		hdr, pErr := proxyproto.Read(br)
		if pErr != nil {
			gotCh <- "ERR:" + pErr.Error()
			return
		}
		buf := make([]byte, 4)
		_, _ = io.ReadFull(br, buf)
		gotCh <- hdr.SourceAddr.String() + "|" + string(buf)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	shim, err := StartProxyProtoShim(ctx, "127.0.0.1:0", backend.Addr().String(), 2)
	if err != nil {
		t.Fatalf("StartProxyProtoShim: %v", err)
	}
	defer shim.Stop()

	c, err := net.DialTimeout("tcp", shim.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial shim: %v", err)
	}
	wantSrc := c.LocalAddr().String()
	_, _ = c.Write([]byte("PING"))
	_ = c.Close()

	select {
	case got := <-gotCh:
		if got != wantSrc+"|PING" {
			t.Fatalf("shim proxyproto mismatch: got %q want %q", got, wantSrc+"|PING")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for shim payload")
	}
}
