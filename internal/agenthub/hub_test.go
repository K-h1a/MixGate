package agenthub

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/models"
	"mixgate/internal/pki"
)

func setupHubTestEnv(t *testing.T) (*database.Store, *pki.CA, *Hub) {
	t.Helper()
	dir := t.TempDir()
	key, err := crypto.LoadOrCreateMasterKey("", filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("master key: %v", err)
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("encryptor: %v", err)
	}
	store, err := database.Open(filepath.Join(dir, "test.db"), enc)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	ca, err := pki.EnsureCAWithBits(context.Background(), store, 2048, "127.0.0.1")
	if err != nil {
		t.Fatalf("EnsureCA: %v", err)
	}
	hub := NewHub(store, ca)
	return store, ca, hub
}

func TestMTLSHandshakeTelemetryAndQuotaEnforcement(t *testing.T) {
	store, ca, hub := setupHubTestEnv(t)
	ctx := context.Background()

	passHash, _ := crypto.HashPassword("SuperSecret123!")
	adminID, err := store.CreateAdmin(ctx, &models.Admin{
		Username:     "reseller1",
		PasswordHash: passHash,
		Role:         models.RoleReseller,
		CustomPath:   "/r1",
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}

	keyPEM, csrPEM, err := pki.GenerateClientKeyAndCSR("node1", 2048)
	if err != nil {
		t.Fatalf("csr: %v", err)
	}
	nodeUUID := "uuid-mtls-test-1"
	certPEM, fp, err := ca.SignAgentCSR(csrPEM, nodeUUID, 24*time.Hour)
	if err != nil {
		t.Fatalf("sign csr: %v", err)
	}

	nodeID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID:        nodeUUID,
		Name:            "de-1",
		Host:            "127.0.0.1",
		CertFingerprint: fp,
		Status:          "offline",
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	inbID, err := store.CreateInbound(ctx, &models.Inbound{
		NodeID:       nodeID,
		Tag:          "wg0",
		Protocol:     "wireguard",
		Engine:       "kernel_wg",
		ListenPort:   51820,
		SettingsJSON: `{"interface_name":"wg0"}`,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}

	clientID, err := store.CreateClient(ctx, &models.Client{
		AdminID:           adminID,
		InboundID:         inbID,
		EmailOrName:       "alice",
		SubToken:          "tok123",
		ConfigJSON:        `{"public_key":"abc"}`,
		TrafficLimitBytes: 1000,
		OnHold:            true,
		OnHoldDurationSec: 86400,
		MaxDevices:        1,
		Enabled:           true,
	})
	if err != nil {
		t.Fatalf("create client: %v", err)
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
	dialer := websocket.Dialer{TLSClientConfig: clientTLS}
	ws, _, err := dialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("mTLS ws dial failed: %v", err)
	}
	defer ws.Close()

	var initialEnv Envelope
	if err := ws.ReadJSON(&initialEnv); err != nil {
		t.Fatalf("expected initial SYNC_STATE: %v", err)
	}
	if initialEnv.Type != TypeSyncState {
		t.Fatalf("expected SYNC_STATE, got %s", initialEnv.Type)
	}

	hbPayload, _ := json.Marshal(HeartbeatPayload{
		AgentVersion:      "0.2.0-test",
		CPUUsage:          22.5,
		RAMUsage:          45.0,
		DiskUsage:         30.0,
		NetRxRate:         2048,
		NetTxRate:         1024,
		ActiveConnections: 1,
		PeerStats: []PeerTrafficStat{
			{
				ClientID:          clientID,
				InboundID:         inbID,
				Identifier:        "abc",
				RxBytes:           600,
				TxBytes:           500,
				LastHandshakeUnix: time.Now().UTC().Unix(),
				Online:            true,
			},
		},
		FlappingEvents: []FlappingEvent{
			{
				ClientID:       clientID,
				InboundID:      inbID,
				PublicKey:      "abc",
				DistinctIPs:    []string{"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"},
				WindowSeconds:  60,
				DetectedAtUnix: time.Now().UTC().Unix(),
			},
		},
	})
	if err := ws.WriteJSON(Envelope{Type: TypeHeartbeatTelemetry, Payload: hbPayload}); err != nil {
		t.Fatalf("send heartbeat: %v", err)
	}

	var resyncEnv Envelope
	_ = ws.SetReadDeadline(time.Now().Add(3 * time.Second))
	if err := ws.ReadJSON(&resyncEnv); err != nil {
		t.Fatalf("expected resync SYNC_STATE after quota exceeded: %v", err)
	}
	if resyncEnv.Type != TypeSyncState {
		t.Fatalf("expected SYNC_STATE resync, got %s", resyncEnv.Type)
	}

	updatedClient, err := store.GetClientByID(ctx, clientID)
	if err != nil {
		t.Fatalf("get client: %v", err)
	}
	if updatedClient.Enabled {
		t.Fatalf("expected client to be auto-disabled when traffic_used >= traffic_limit")
	}
	if updatedClient.FirstConnectedAt == nil || updatedClient.ExpiryTime == nil {
		t.Fatalf("expected On-Hold client to activate first_connected_at and expiry_time")
	}
	if updatedClient.FlappingCount != 1 || !updatedClient.Throttled {
		t.Fatalf("expected flapping_count=1 and throttled=true")
	}

	updatedAdmin, err := store.GetAdminByID(ctx, adminID)
	if err != nil {
		t.Fatalf("get admin: %v", err)
	}
	if updatedAdmin.TrafficUsedBytes != 1100 {
		t.Fatalf("expected admin traffic_used_bytes=1100, got %d", updatedAdmin.TrafficUsedBytes)
	}

	badDialer := websocket.Dialer{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	if _, _, err := badDialer.Dial(wsURL, nil); err == nil {
		t.Fatalf("expected mTLS server to reject connection without client cert")
	}
}

func TestZeroShellDisallowedMessageType(t *testing.T) {
	if IsAllowedMessageType("EXEC_SHELL") {
		t.Fatalf("EXEC_SHELL must never be allowed")
	}
	if !IsAllowedMessageType(TypeHeartbeatTelemetry) || !IsAllowedMessageType(TypeSyncState) {
		t.Fatalf("expected standard RPC message types to be allowed")
	}
}
