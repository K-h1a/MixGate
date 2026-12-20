package tunnelengine

import (
	"strings"
	"testing"
	"time"

	"mixgate/internal/agenthub"
)

func TestAsyncReconcileReservedPortAndNoDeadlock(t *testing.T) {
	mgr := NewManager(t.TempDir())
	defer mgr.StopAll()
	mgr.SetReservedPorts(9443)
	mgr.SetMasterRelay("https://127.0.0.1:9443", nil)

	done := make(chan error, 1)
	mgr.EnqueueReconcile([]agenthub.SyncTunnelItem{
		{
			TunnelID:      101,
			Name:          "conflict-control-port",
			Role:          "iran",
			Engine:        "native",
			Mode:          "direct",
			CarryTCP:      true,
			ListenPort:    9443,
			TargetPort:    443,
			PeerHost:      "127.0.0.1",
			Enabled:       true,
		},
	}, func(err error) {
		done <- err
	})

	snapDone := make(chan struct{})
	go func() {
		_ = mgr.Snapshot()
		_ = mgr.CollectTelemetry()
		close(snapDone)
	}()

	select {
	case <-snapDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Snapshot/CollectTelemetry deadlocked during async reconcile")
	}

	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "reserved agent control port") {
			t.Fatalf("expected reserved control port error, got: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("async reconcile did not complete within timeout")
	}

	tel := mgr.CollectTelemetry()
	if len(tel) != 1 || tel[0].TunnelID != 101 || tel[0].Status != "down" {
		t.Fatalf("expected failed tunnel reported in telemetry, got: %+v", tel)
	}
}

func TestReconcilePanicRecovery(t *testing.T) {
	mgr := NewManager(t.TempDir())
	defer mgr.StopAll()

	done := make(chan error, 1)
	mgr.EnqueueReconcile([]agenthub.SyncTunnelItem{
		{
			TunnelID:   202,
			Name:       "bad-engine",
			Role:       "iran",
			Engine:     "nonexistent_engine_xyz",
			ListenPort: 0,
			Enabled:    true,
		},
	}, func(err error) {
		done <- err
	})

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected error for invalid tunnel config, got nil")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("async reconcile timed out")
	}
}
