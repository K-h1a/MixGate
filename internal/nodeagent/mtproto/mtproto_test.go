package mtproto

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/9seconds/mtg/v2/mtglib"

	"mixgate/internal/agenthub"
)

func TestMTProtoFakeTLSSecretAndLinks(t *testing.T) {
	bare, full, err := GenerateFakeTLSSecretPair("cloudflare.com")
	if err != nil {
		t.Fatalf("GenerateFakeTLSSecretPair failed: %v", err)
	}
	if len(bare) != 32 {
		t.Fatalf("expected 32-char bare secret, got %d", len(bare))
	}
	if !strings.HasPrefix(full, "ee"+bare) {
		t.Fatalf("expected full secret to start with ee+bare, got %s", full)
	}
	if err := ValidateFakeTLSSecret(full); err != nil {
		t.Fatalf("ValidateFakeTLSSecret failed: %v", err)
	}
	parsed, err := mtglib.ParseSecret(full)
	if err != nil {
		t.Fatalf("mtglib.ParseSecret failed: %v", err)
	}
	if parsed.Host != "cloudflare.com" {
		t.Fatalf("expected parsed Fake-TLS host cloudflare.com, got %q", parsed.Host)
	}

	tgURI, tmeURL := BuildTelegramLinks("198.51.100.10", 443, full)
	if !strings.HasPrefix(tgURI, "tg://proxy?server=198.51.100.10&port=443&secret="+full) {
		t.Fatalf("unexpected tg:// URI: %s", tgURI)
	}
	if !strings.HasPrefix(tmeURL, "https://t.me/proxy?server=198.51.100.10&port=443&secret="+full) {
		t.Fatalf("unexpected t.me URL: %s", tmeURL)
	}
}

func TestCountingConnTracksRxTxBytes(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var rx, tx atomic.Int64
	wrapped := WrapCountingConn(c1, &rx, &tx)

	payloadOut := []byte("hello-telegram-mtproto")
	payloadIn := []byte("response-from-dc")

	go func() {
		buf := make([]byte, len(payloadOut))
		_, _ = io.ReadFull(c2, buf)
		_, _ = c2.Write(payloadIn)
	}()

	if _, err := wrapped.Write(payloadOut); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	got := make([]byte, len(payloadIn))
	if _, err := io.ReadFull(wrapped, got); err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if !bytes.Equal(got, payloadIn) {
		t.Fatalf("payload mismatch: %q", string(got))
	}
	if tx.Load() != int64(len(payloadOut)) {
		t.Fatalf("expected tx=%d got %d", len(payloadOut), tx.Load())
	}
	if rx.Load() != int64(len(payloadIn)) {
		t.Fatalf("expected rx=%d got %d", len(payloadIn), rx.Load())
	}
}

func TestMTProtoManagerLifecycleWithMTGv2(t *testing.T) {
	secret, err := GenerateFakeTLSSecret("bing.com")
	if err != nil {
		t.Fatalf("generate secret: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	freePort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	settingsRaw, _ := json.Marshal(InboundSettings{
		Secret:        secret,
		FakeTLSDomain: "bing.com",
		Concurrency:   64,
		PreferIP:      "prefer-ipv4",
	})

	mgr := NewManager()
	defer mgr.StopAll()

	inbounds := []agenthub.SyncInbound{
		{
			InboundID:  77,
			Tag:        "tg-mtproto",
			Protocol:   "mtproto",
			Engine:     "mtproto",
			ListenPort: freePort,
			Enabled:    true,
			Settings:   settingsRaw,
			Clients: []agenthub.SyncClient{
				{ClientID: 12, EmailOrName: "tg-user", Enabled: true},
			},
		},
	}

	if err := mgr.Reconcile(inbounds); err != nil {
		t.Fatalf("Reconcile mtg/v2 failed: %v", err)
	}

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", "0"))
	_ = conn
	_ = err

	if err := mgr.Reconcile(nil); err != nil {
		t.Fatalf("Reconcile stop failed: %v", err)
	}
}
