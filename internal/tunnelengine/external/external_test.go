package external

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mixgate/internal/agenthub"
)

func TestGenerateBackhaulTOMLServerAndClient(t *testing.T) {
	serverCfg := agenthub.SyncTunnelItem{
		TunnelID:      10,
		Name:          "ir-bh-1",
		Role:          "iran",
		Engine:        "backhaul",
		Mode:          "wssmux",
		CarryTCP:      true,
		CarryUDP:      true,
		ListenPort:    26704,
		TargetPort:    443,
		TransportPort: 44379,
		PSK:           "super-secret-bh-token",
		NoDelay:       true,
		MuxConns:      6,
		ChannelSize:   1024,
		HeartbeatSec:  15,
		KeepaliveSec:  25,
	}
	srvTOML, err := GenerateBackhaulTOML(serverCfg, 39100, "/etc/mixgate/bh.crt", "/etc/mixgate/bh.key")
	if err != nil {
		t.Fatalf("GenerateBackhaulTOML server: %v", err)
	}
	for _, want := range []string{
		"[server]",
		`bind_addr = "0.0.0.0:44379"`,
		`transport = "wssmux"`,
		"accept_udp = true",
		`token = "super-secret-bh-token"`,
		"mux_version = 2",
		"sniffer = true",
		"web_port = 39100",
		`tls_cert = "/etc/mixgate/bh.crt"`,
		`tls_key = "/etc/mixgate/bh.key"`,
		`ports = ["26704=443"]`,
	} {
		if !strings.Contains(srvTOML, want) {
			t.Fatalf("server TOML missing %q:\n%s", want, srvTOML)
		}
	}

	clientCfg := serverCfg
	clientCfg.Role = "foreign"
	clientCfg.PeerHost = "95.38.150.6"
	clientCfg.ConnectionPool = 12
	clientCfg.AggressivePool = true
	cliTOML, err := GenerateBackhaulTOML(clientCfg, 0, "", "")
	if err != nil {
		t.Fatalf("GenerateBackhaulTOML client: %v", err)
	}
	for _, want := range []string{
		"[client]",
		`remote_addr = "95.38.150.6:44379"`,
		`transport = "wssmux"`,
		`token = "super-secret-bh-token"`,
		"connection_pool = 12",
		"aggressive_pool = true",
		"mux_version = 2",
	} {
		if !strings.Contains(cliTOML, want) {
			t.Fatalf("client TOML missing %q:\n%s", want, cliTOML)
		}
	}
}

func TestGenerateRatholeTOMLTCPNoiseAndUDP(t *testing.T) {
	priv, pub, err := GenerateNoiseKeypair()
	if err != nil {
		t.Fatalf("GenerateNoiseKeypair: %v", err)
	}
	derivedPub, err := DeriveNoisePublicKey(priv)
	if err != nil || derivedPub != pub {
		t.Fatalf("DeriveNoisePublicKey mismatch: got %q want %q err=%v", derivedPub, pub, err)
	}

	srvCfg := agenthub.SyncTunnelItem{
		TunnelID:        21,
		Name:            "ir-wg-rathole",
		Role:            "iran",
		Engine:          "rathole",
		Mode:            "noise",
		CarryTCP:        true,
		CarryUDP:        true,
		ListenPort:      51820,
		TargetPort:      51820,
		TransportPort:   23333,
		PSK:             "rathole-token-xyz",
		NoisePrivateKey: priv,
		NoisePublicKey:  pub,
	}
	srvTOML, err := GenerateRatholeTOML(srvCfg, "", "")
	if err != nil {
		t.Fatalf("GenerateRatholeTOML server: %v", err)
	}
	for _, want := range []string{
		"[server]",
		`bind_addr = "0.0.0.0:23333"`,
		`default_token = "rathole-token-xyz"`,
		"[server.transport]",
		`type = "noise"`,
		"[server.transport.noise]",
		`local_private_key = "` + priv + `"`,
		"[server.services.ir_wg_rathole_21_tcp]",
		`type = "tcp"`,
		"[server.services.ir_wg_rathole_21_udp]",
		`type = "udp"`,
	} {
		if !strings.Contains(srvTOML, want) {
			t.Fatalf("rathole server TOML missing %q:\n%s", want, srvTOML)
		}
	}

	cliCfg := srvCfg
	cliCfg.Role = "foreign"
	cliCfg.PeerHost = "95.38.150.6"
	cliTOML, err := GenerateRatholeTOML(cliCfg, "", "")
	if err != nil {
		t.Fatalf("GenerateRatholeTOML client: %v", err)
	}
	for _, want := range []string{
		"[client]",
		`remote_addr = "95.38.150.6:23333"`,
		`remote_public_key = "` + pub + `"`,
		"[client.services.ir_wg_rathole_21_tcp]",
		"[client.services.ir_wg_rathole_21_udp]",
		`local_addr = "127.0.0.1:51820"`,
	} {
		if !strings.Contains(cliTOML, want) {
			t.Fatalf("rathole client TOML missing %q:\n%s", want, cliTOML)
		}
	}
}

func TestGenerateGOSTYAMLAndPrometheusParsing(t *testing.T) {
	srvCfg := agenthub.SyncTunnelItem{
		TunnelID:      33,
		Name:          "ir-gost-mwss",
		Role:          "iran",
		Engine:        "gost",
		Mode:          "relay+mwss",
		CarryTCP:      true,
		CarryUDP:      true,
		ListenPort:    8443,
		TargetPort:    20443,
		TransportPort: 38443,
		PSK:           "gost-secret-999",
		WSPath:        "/cdn-ws",
	}
	srvYAML, err := GenerateGOSTYAML(srvCfg, 39200)
	if err != nil {
		t.Fatalf("GenerateGOSTYAML server: %v", err)
	}
	for _, want := range []string{
		"type: relay",
		"bind: true",
		"type: mwss",
		`password: "gost-secret-999"`,
		`path: "/cdn-ws"`,
		`addr: "127.0.0.1:39200"`,
	} {
		if !strings.Contains(srvYAML, want) {
			t.Fatalf("gost server YAML missing %q:\n%s", want, srvYAML)
		}
	}

	cliCfg := srvCfg
	cliCfg.Role = "foreign"
	cliCfg.PeerHost = "95.38.150.6"
	cliYAML, err := GenerateGOSTYAML(cliCfg, 39201)
	if err != nil {
		t.Fatalf("GenerateGOSTYAML client: %v", err)
	}
	for _, want := range []string{
		"type: rtcp",
		"type: rudp",
		`addr: "127.0.0.1:20443"`,
		`addr: "95.38.150.6:38443"`,
		"type: mwss",
		"chains:",
	} {
		if !strings.Contains(cliYAML, want) {
			t.Fatalf("gost client YAML missing %q:\n%s", want, cliYAML)
		}
	}

	sampleMetrics := `
# HELP gost_service_transfer_input_bytes_total Total input bytes
gost_service_transfer_input_bytes_total{service="svc_rtcp"} 12345
gost_service_transfer_input_bytes_total{service="svc_rudp"} 54321
gost_service_transfer_output_bytes_total{service="svc_rtcp"} 99999
gost_service_requests_in_flight{service="svc_rtcp"} 7
`
	if got := ParseGOSTPrometheusMetrics(sampleMetrics); got != 66666 {
		t.Fatalf("expected rx 66666, got %d", got)
	}
	if got := ParseGOSTPrometheusOutputMetrics(sampleMetrics); got != 99999 {
		t.Fatalf("expected tx 99999, got %d", got)
	}
	if got := ParseGOSTPrometheusInFlight(sampleMetrics); got != 7 {
		t.Fatalf("expected in-flight 7, got %d", got)
	}
}

func TestInstallerTrustedURLAndArchiveExtraction(t *testing.T) {
	if err := ValidateTrustedURL("https://evil.example.com/backhaul.tar.gz", ""); err == nil {
		t.Fatalf("expected untrusted host to be rejected")
	}
	if err := ValidateTrustedURL("http://github.com/Musixal/Backhaul/releases/latest/download/backhaul_linux_amd64.tar.gz", ""); err == nil {
		t.Fatalf("expected non-https url to be rejected")
	}
	if err := ValidateTrustedURL("https://github.com/Musixal/Backhaul/releases/latest/download/backhaul_linux_amd64.tar.gz", ""); err != nil {
		t.Fatalf("expected official github url to be accepted: %v", err)
	}

	tarPayload := buildMockTarGz(t, "backhaul", []byte("#!/bin/sh\necho backhaul v0.6.5\n"))
	zipPayload := buildMockZip(t, "rathole", []byte("#!/bin/sh\necho rathole 0.5.0\n"))
	gostPayload := buildMockTarGz(t, "gost", []byte("#!/bin/sh\necho gost 3.2.6\n"))

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "backhaul"):
			_, _ = w.Write(tarPayload)
		case strings.Contains(r.URL.Path, "rathole"):
			_, _ = w.Write(zipPayload)
		case strings.Contains(r.URL.Path, "gost"):
			_, _ = w.Write(gostPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	engDir := t.TempDir()
	opts := &InstallOptions{
		EnginesDir:       engDir,
		HTTPClient:       ts.Client(),
		GOARCH:           "amd64",
		AllowTestBaseURL: ts.URL,
		Force:            true,
	}

	for _, eng := range []string{"backhaul", "rathole", "gost"} {
		info, err := InstallEngine(context.Background(), engDir, eng, "latest", opts)
		if err != nil {
			t.Fatalf("InstallEngine(%s) failed: %v", eng, err)
		}
		if !info.Installed {
			t.Fatalf("expected %s installed=true", eng)
		}
		binPath := filepath.Join(engDir, eng)
		st, err := os.Stat(binPath)
		if err != nil {
			t.Fatalf("stat %s: %v", binPath, err)
		}
		if st.Size() == 0 {
			t.Fatalf("expected non-empty extracted binary for %s", eng)
		}
	}

	detected := DetectInstalledEngines(engDir)
	for _, eng := range []string{"native", "backhaul", "rathole", "gost"} {
		if !detected[eng].Installed {
			t.Fatalf("expected %s detected as installed", eng)
		}
	}
}

func TestInstallEnginePrefersMasterRelayAndFallsBackToDirect(t *testing.T) {
	tarPayload := buildMockTarGz(t, "backhaul", []byte("#!/bin/sh\necho backhaul v0.6.5\n"))
	sum := sha256.Sum256(tarPayload)
	sumHex := hex.EncodeToString(sum[:])

	var relayHits atomic.Int32
	var directHits atomic.Int32

	relaySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		relayHits.Add(1)
		w.Header().Set("X-Artifact-SHA256", sumHex)
		_, _ = w.Write(tarPayload)
	}))
	defer relaySrv.Close()

	directSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directHits.Add(1)
		_, _ = w.Write(tarPayload)
	}))
	defer directSrv.Close()

	engDir := t.TempDir()
	info, err := InstallEngine(context.Background(), engDir, "backhaul", "latest", &InstallOptions{
		EnginesDir:        engDir,
		HTTPClient:        directSrv.Client(),
		MasterHTTPClient:  relaySrv.Client(),
		MasterArtifactURL: relaySrv.URL + "/agent/artifacts/backhaul/latest/amd64",
		AllowTestBaseURL:  directSrv.URL,
		GOARCH:            "amd64",
		RetryBaseDelay:    10 * time.Millisecond,
		Force:             true,
	})
	if err != nil || !info.Installed {
		t.Fatalf("InstallEngine via relay failed: %v", err)
	}
	if relayHits.Load() != 1 || directHits.Load() != 0 {
		t.Fatalf("expected relay=1 direct=0, got relay=%d direct=%d", relayHits.Load(), directHits.Load())
	}

	brokenRelay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer brokenRelay.Close()

	engDir2 := t.TempDir()
	info2, err := InstallEngine(context.Background(), engDir2, "backhaul", "latest", &InstallOptions{
		EnginesDir:        engDir2,
		HTTPClient:        directSrv.Client(),
		MasterHTTPClient:  brokenRelay.Client(),
		MasterArtifactURL: brokenRelay.URL + "/agent/artifacts/backhaul/latest/amd64",
		AllowTestBaseURL:  directSrv.URL,
		GOARCH:            "amd64",
		RetryBaseDelay:    10 * time.Millisecond,
		Force:             true,
	})
	if err != nil || !info2.Installed {
		t.Fatalf("InstallEngine fallback to direct failed: %v", err)
	}
	if directHits.Load() != 1 {
		t.Fatalf("expected direct fallback hit=1, got %d", directHits.Load())
	}
}

func buildMockTarGz(t *testing.T, name string, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	if err := tw.WriteHeader(&tar.Header{
		Name: name,
		Mode: 0o755,
		Size: int64(len(data)),
	}); err != nil {
		t.Fatalf("tar header: %v", err)
	}
	if _, err := tw.Write(data); err != nil {
		t.Fatalf("tar write: %v", err)
	}
	_ = tw.Close()
	_ = gzw.Close()
	return buf.Bytes()
}

func buildMockZip(t *testing.T, name string, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(name)
	if err != nil {
		t.Fatalf("zip create: %v", err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatalf("zip write: %v", err)
	}
	_ = zw.Close()
	return buf.Bytes()
}
