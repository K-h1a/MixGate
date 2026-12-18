package agenthub

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mixgate/internal/models"
	"mixgate/internal/pki"
)

func TestArtifactRelayCacheMTLSAndDeduplication(t *testing.T) {
	store, ca, hub := setupHubTestEnv(t)
	ctx := context.Background()

	cacheDir := t.TempDir()
	hub.SetArtifactCacheDir(cacheDir)

	mixelBin := []byte("ELF-MOCK-MIXEL-BINARY-v0.4.1-PAYLOAD")
	mixelSum := sha256.Sum256(mixelBin)
	mixelHex := hex.EncodeToString(mixelSum[:])

	backhaulArchive := []byte("MOCK-BACKHAUL-TAR-GZ-ARCHIVE-CONTENT")
	backhaulSum := sha256.Sum256(backhaulArchive)
	backhaulHex := hex.EncodeToString(backhaulSum[:])

	xrayArchive := []byte("MOCK-XRAY-ZIP-ARCHIVE-CONTENT")

	var mixelHits atomic.Int32
	var backhaulHits atomic.Int32
	var xrayHits atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v0.4.1/checksums.txt":
			_, _ = fmt.Fprintf(w, "%s  mixel-linux-amd64\n", mixelHex)
		case "/v0.4.1/mixel-linux-amd64":
			n := mixelHits.Add(1)
			if n == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write(mixelBin)
		case "/backhaul/latest/backhaul_linux_amd64.tar.gz":
			backhaulHits.Add(1)
			time.Sleep(40 * time.Millisecond)
			_, _ = w.Write(backhaulArchive)
		case "/xray/v26.1.1/Xray-linux-64.zip":
			xrayHits.Add(1)
			_, _ = w.Write(xrayArchive)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	hub.SetReleaseBaseURL(upstream.URL)
	hub.ArtifactCache().SetUpstreamBaseURL("backhaul", upstream.URL+"/backhaul")
	hub.ArtifactCache().SetUpstreamBaseURL("xray", upstream.URL+"/xray")
	hub.ArtifactCache().SetTimeouts(15*time.Second, 5*time.Second, 20*time.Millisecond)

	keyPEM, csrPEM, err := pki.GenerateClientKeyAndCSR("iran-mixel", 2048)
	if err != nil {
		t.Fatalf("csr: %v", err)
	}
	nodeUUID := "uuid-relay-mixel-1"
	certPEM, fp, err := ca.SignAgentCSRWithRole(csrPEM, nodeUUID, models.NodeRoleMixel, 24*time.Hour)
	if err != nil {
		t.Fatalf("sign csr: %v", err)
	}
	if _, err := store.CreateNode(ctx, &models.Node{
		NodeUUID:        nodeUUID,
		Name:            "ir-relay-cache-test",
		Host:            "127.0.0.1",
		NodeRole:        models.NodeRoleMixel,
		AgentVersion:    "v0.4.0",
		CertFingerprint: fp,
		Status:          "online",
	}); err != nil {
		t.Fatalf("create node: %v", err)
	}

	srv := httptest.NewUnstartedServer(hub.Handler())
	srv.TLS = ca.ServerTLSConfig()
	srv.StartTLS()
	defer srv.Close()

	unauthClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	if _, err := unauthClient.Get(srv.URL + "/agent/artifacts/mixel/v0.4.1/amd64"); err == nil {
		t.Fatalf("expected unauthenticated request without client cert to fail mTLS handshake")
	}

	clientTLS, err := pki.ClientTLSConfig(ca.CertPEM, certPEM, keyPEM, "127.0.0.1")
	if err != nil {
		t.Fatalf("client TLS: %v", err)
	}
	mtlsClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: clientTLS},
	}

	resp1, err := mtlsClient.Get(srv.URL + "/agent/artifacts/mixel/v0.4.1/amd64")
	if err != nil {
		t.Fatalf("first mixel fetch failed: %v", err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on first mixel fetch, got %d (%s)", resp1.StatusCode, string(body1))
	}
	if string(body1) != string(mixelBin) {
		t.Fatalf("mixel body mismatch: got %q", string(body1))
	}
	if resp1.Header.Get("X-Artifact-Cache") != "MISS" {
		t.Fatalf("expected X-Artifact-Cache=MISS, got %q", resp1.Header.Get("X-Artifact-Cache"))
	}
	if resp1.Header.Get("X-Artifact-SHA256") != mixelHex {
		t.Fatalf("expected X-Artifact-SHA256=%s, got %q", mixelHex, resp1.Header.Get("X-Artifact-SHA256"))
	}
	if mixelHits.Load() != 2 {
		t.Fatalf("expected automatic retry on 503 (2 upstream calls), got %d", mixelHits.Load())
	}

	resp2, err := mtlsClient.Get(srv.URL + "/agent/artifacts/mixel/v0.4.1/amd64")
	if err != nil {
		t.Fatalf("second mixel fetch failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || string(body2) != string(mixelBin) {
		t.Fatalf("cached mixel fetch mismatch: status=%d", resp2.StatusCode)
	}
	if resp2.Header.Get("X-Artifact-Cache") != "HIT" {
		t.Fatalf("expected X-Artifact-Cache=HIT on second fetch, got %q", resp2.Header.Get("X-Artifact-Cache"))
	}
	if mixelHits.Load() != 2 {
		t.Fatalf("expected cache hit to avoid upstream call, got %d hits", mixelHits.Load())
	}

	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := mtlsClient.Get(srv.URL + "/agent/artifacts/backhaul/latest/amd64")
			if err != nil {
				errs <- err
				return
			}
			b, _ := io.ReadAll(r.Body)
			_ = r.Body.Close()
			if r.StatusCode != http.StatusOK || string(b) != string(backhaulArchive) {
				errs <- fmt.Errorf("unexpected status %d body len %d", r.StatusCode, len(b))
				return
			}
			if r.Header.Get("X-Artifact-SHA256") != backhaulHex {
				errs <- fmt.Errorf("unexpected backhaul sha %q", r.Header.Get("X-Artifact-SHA256"))
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent backhaul fetch error: %v", e)
	}
	if backhaulHits.Load() != 1 {
		t.Fatalf("expected singleflight deduplication (1 upstream hit), got %d", backhaulHits.Load())
	}

	xrayResp, err := mtlsClient.Get(srv.URL + "/agent/artifacts/xray/v26.1.1/amd64")
	if err != nil {
		t.Fatalf("xray artifact fetch failed: %v", err)
	}
	xrayBody, _ := io.ReadAll(xrayResp.Body)
	_ = xrayResp.Body.Close()
	if xrayResp.StatusCode != http.StatusOK || string(xrayBody) != string(xrayArchive) {
		t.Fatalf("unexpected xray artifact response: status=%d", xrayResp.StatusCode)
	}
	if xrayHits.Load() != 1 {
		t.Fatalf("expected 1 xray upstream hit, got %d", xrayHits.Load())
	}

	badResp, err := mtlsClient.Get(srv.URL + "/agent/artifacts/unknown-kind/v1.0.0/amd64")
	if err != nil {
		t.Fatalf("invalid kind request error: %v", err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid artifact kind, got %d", badResp.StatusCode)
	}

	cachedList, totalBytes, err := hub.ArtifactCache().ListCached()
	if err != nil {
		t.Fatalf("ListCached: %v", err)
	}
	if len(cachedList) != 3 || totalBytes == 0 {
		t.Fatalf("expected 3 cached artifacts, got count=%d bytes=%d", len(cachedList), totalBytes)
	}
	removed, err := hub.ArtifactCache().Clear()
	if err != nil || removed != 3 {
		t.Fatalf("expected Clear to remove 3 artifacts, got removed=%d err=%v", removed, err)
	}
	if strings.TrimSpace(hub.ArtifactCache().CacheDir()) != cacheDir {
		t.Fatalf("unexpected cache dir: %q", hub.ArtifactCache().CacheDir())
	}
}
