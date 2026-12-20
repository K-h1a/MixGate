package mtproto

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
	if !mgr.IsRunning() {
		t.Fatalf("expected mtproto manager IsRunning() == true")
	}

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", freePort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial mtproto listener on :%d failed: %v", freePort, err)
	}
	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	clientHello := []byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00}
	if _, wErr := conn.Write(clientHello); wErr != nil {
		t.Fatalf("write fake-tls probe failed: %v", wErr)
	}
	_ = conn.Close()

	if err := mgr.Reconcile(nil); err != nil {
		t.Fatalf("Reconcile stop failed: %v", err)
	}
	if mgr.IsRunning() {
		t.Fatalf("expected mtproto manager IsRunning() == false after stop")
	}
}

func TestMTProtoDefaultConcurrency8192AndSecretMatch(t *testing.T) {
	secret, err := GenerateFakeTLSSecret("cloudflare.com")
	if err != nil {
		t.Fatalf("GenerateFakeTLSSecret: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc port: %v", err)
	}
	freePort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	settingsRaw, _ := json.Marshal(InboundSettings{
		Secret:        secret,
		FakeTLSDomain: "cloudflare.com",
		ListenIP:      "127.0.0.1",
	})
	mgr := NewManager()
	defer mgr.StopAll()

	if err := mgr.Reconcile([]agenthub.SyncInbound{
		{
			InboundID:  88,
			Tag:        "tg-default-conc",
			Protocol:   "mtproto",
			Engine:     "mtproto",
			ListenPort: freePort,
			Enabled:    true,
			Settings:   settingsRaw,
		},
	}); err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}

	mgr.mu.Lock()
	inst := mgr.instances[88]
	mgr.mu.Unlock()
	if inst == nil {
		t.Fatal("expected active instance 88")
	}
	if inst.concurrency != 8192 {
		t.Fatalf("expected default concurrency 8192, got %d", inst.concurrency)
	}
	if inst.secret != strings.ToLower(secret) {
		t.Fatalf("secret mismatch: inst=%q want=%q", inst.secret, strings.ToLower(secret))
	}
	tgURI, tmeURL := BuildTelegramLinks("127.0.0.1", freePort, inst.secret)
	if !strings.Contains(tgURI, "secret="+inst.secret) || !strings.Contains(tmeURL, "secret="+inst.secret) {
		t.Fatalf("exported telegram links do not match active secret: %s / %s", tgURI, tmeURL)
	}
}
