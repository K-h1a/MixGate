package agenthub

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"mixgate/internal/models"
	"mixgate/internal/pki"
	"mixgate/internal/selfupdate"
)

func TestHubAutoDispatchesSelfUpdateOnVersionMismatch(t *testing.T) {
	store, ca, hub := setupHubTestEnv(t)
	ctx := context.Background()

	binBytes := []byte("mock-node-mix-v0.2.0-elf")
	sum := sha256.Sum256(binBytes)
	expectedSHA := hex.EncodeToString(sum[:])

	relSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v0.2.0/checksums.txt" {
			_, _ = fmt.Fprintf(w, "%s  node_mix-linux-amd64\n", expectedSHA)
			return
		}
		http.NotFound(w, r)
	}))
	defer relSrv.Close()

	hub.SetReleaseBaseURL(relSrv.URL)
	hub.SetMasterVersion("v0.2.0")

	keyPEM, csrPEM, err := pki.GenerateClientKeyAndCSR("outdated-node", 2048)
	if err != nil {
		t.Fatalf("csr: %v", err)
	}
	nodeUUID := "uuid-autoupdate-1"
	certPEM, fp, err := ca.SignAgentCSRWithRole(csrPEM, nodeUUID, models.NodeRoleMix, 24*time.Hour)
	if err != nil {
		t.Fatalf("sign csr: %v", err)
	}

	nodeID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID:        nodeUUID,
		Name:            "outdated-de",
		Host:            "127.0.0.1",
		NodeRole:        models.NodeRoleMix,
		AgentVersion:    "v0.1.0",
		CertFingerprint: fp,
		Status:          "offline",
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	srv := httptest.NewUnstartedServer(hub.Handler())
	srv.TLS = ca.ServerTLSConfig()
	srv.StartTLS()
	defer srv.Close()

	clientTLS, err := pki.ClientTLSConfig(ca.CertPEM, certPEM, keyPEM, "127.0.0.1")
	if err != nil {
		t.Fatalf("client TLS: %v", err)
	}

	wsURL := "wss" + strings.TrimPrefix(srv.URL, "https") + "/agent/ws"
	ws, _, err := (&websocket.Dialer{TLSClientConfig: clientTLS}).Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	defer ws.Close()

	var initEnv Envelope
	if err := ws.ReadJSON(&initEnv); err != nil {
		t.Fatalf("read initial sync: %v", err)
	}
	if initEnv.Type != TypeSyncState {
		t.Fatalf("expected initial SYNC_STATE, got %s", initEnv.Type)
	}

	hbRaw, _ := json.Marshal(HeartbeatPayload{
		AgentVersion: "v0.1.0",
		AgentArch:    "amd64",
	})
	if err := ws.WriteJSON(Envelope{Type: TypeHeartbeatTelemetry, Payload: hbRaw}); err != nil {
		t.Fatalf("send heartbeat: %v", err)
	}

	_ = ws.SetReadDeadline(time.Now().Add(4 * time.Second))
	var updateEnv Envelope
	if err := ws.ReadJSON(&updateEnv); err != nil {
		t.Fatalf("expected SELF_UPDATE envelope from hub: %v", err)
	}
	if updateEnv.Type != TypeSelfUpdate {
		t.Fatalf("expected %s, got %s", TypeSelfUpdate, updateEnv.Type)
	}
	var upPayload SelfUpdatePayload
	if err := json.Unmarshal(updateEnv.Payload, &upPayload); err != nil {
		t.Fatalf("unmarshal SELF_UPDATE: %v", err)
	}
	if upPayload.TargetVersion != "v0.2.0" || upPayload.ExpectedSHA256 != expectedSHA {
		t.Fatalf("unexpected SELF_UPDATE payload: %+v", upPayload)
	}
	if upPayload.MasterArtifactURL != "/agent/artifacts/node_mix/v0.2.0/amd64" {
		t.Fatalf("expected master_artifact_url /agent/artifacts/node_mix/v0.2.0/amd64, got %q", upPayload.MasterArtifactURL)
	}

	stRaw, _ := json.Marshal(UpdateStatusPayload{
		Status:        selfupdate.StatusRestarting,
		TargetVersion: "v0.2.0",
		Message:       "updated and restarting",
	})
	if err := ws.WriteJSON(Envelope{Type: TypeUpdateStatus, Payload: stRaw}); err != nil {
		t.Fatalf("send UPDATE_STATUS: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := hub.GetNodeUpdateState(nodeID)
		if st.Status == selfupdate.StatusRestarting {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("expected hub to record UPDATE_STATUS restarting, got %+v", hub.GetNodeUpdateState(nodeID))
}
