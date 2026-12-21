package agenthub

import (
	"context"
	"encoding/json"
	"net/http"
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

func TestV080MixelUpdateAndRestartEngineRPC(t *testing.T) {
	dir := t.TempDir()
	keyHex := strings.Repeat("b", 64)
	masterKey, _ := crypto.LoadOrCreateMasterKey(keyHex, "")
	enc, _ := crypto.NewEncryptor(masterKey)
	store, err := database.Open(filepath.Join(dir, "mixel.db"), enc)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	ca, err := pki.EnsureCA(ctx, store, "", "127.0.0.1")
	if err != nil {
		t.Fatalf("ensure ca: %v", err)
	}
	hub := NewHub(store, ca)

	relSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "checksums.txt") {
			_, _ = w.Write([]byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  mixel-linux-amd64\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer relSrv.Close()
	hub.SetReleaseBaseURL(relSrv.URL)
	hub.SetMasterVersion("v0.8.0")

	mixelID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID:     "mixel-ir-1",
		Name:         "Iran Relay 1",
		Host:         "198.51.100.55",
		NodeRole:     models.NodeRoleMixel,
		AgentVersion: "v0.7.0",
		Status:       "online",
	})
	if err != nil {
		t.Fatalf("create mixel node: %v", err)
	}

	received := make(chan Envelope, 4)
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			var env Envelope
			if err := conn.ReadJSON(&env); err != nil {
				return
			}
			received <- env
		}
	}))
	defer wsSrv.Close()

	wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http")
	clientConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer clientConn.Close()

	hub.mu.Lock()
	hub.conns[mixelID] = &agentConn{nodeID: mixelID, role: models.NodeRoleMixel, arch: "amd64", ws: clientConn}
	hub.mu.Unlock()

	if err := hub.TriggerNodeUpdate(ctx, mixelID, true); err != nil {
		t.Fatalf("TriggerNodeUpdate on mixel failed: %v", err)
	}
	select {
	case env := <-received:
		if env.Type != TypeSelfUpdate {
			t.Fatalf("expected %s, got %s", TypeSelfUpdate, env.Type)
		}
		var payload SelfUpdatePayload
		_ = json.Unmarshal(env.Payload, &payload)
		if payload.TargetVersion != "v0.8.0" || payload.MasterArtifactURL != "/agent/artifacts/mixel/v0.8.0/amd64" {
			t.Fatalf("unexpected mixel update payload: %+v", payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for mixel UPDATE envelope")
	}

	if err := hub.RestartNodeEngine(ctx, mixelID, "tunnels"); err != nil {
		t.Fatalf("RestartNodeEngine(tunnels) on mixel failed: %v", err)
	}
	select {
	case env := <-received:
		if env.Type != TypeRestartEngine {
			t.Fatalf("expected %s, got %s", TypeRestartEngine, env.Type)
		}
		var payload RestartEnginePayload
		_ = json.Unmarshal(env.Payload, &payload)
		if payload.Engine != "tunnels" {
			t.Fatalf("expected engine=tunnels, got %+v", payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for mixel RESTART_ENGINE(tunnels) envelope")
	}

	if err := hub.RestartNodeEngine(ctx, mixelID, "agent"); err != nil {
		t.Fatalf("RestartNodeEngine(agent) on mixel failed: %v", err)
	}
	select {
	case env := <-received:
		if env.Type != TypeRestartEngine {
			t.Fatalf("expected %s, got %s", TypeRestartEngine, env.Type)
		}
		var payload RestartEnginePayload
		_ = json.Unmarshal(env.Payload, &payload)
		if payload.Engine != "agent" {
			t.Fatalf("expected engine=agent, got %+v", payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for mixel RESTART_ENGINE(agent) envelope")
	}
}
