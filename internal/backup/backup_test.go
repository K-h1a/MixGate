package backup

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/models"
)

func openTestStore(t *testing.T) *database.Store {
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
	store, err := database.Open(filepath.Join(dir, "mixgate.db"), enc)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestEncryptedBackupRestoreRoundTripAndTamperRejection(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t)

	passHash, err := crypto.HashPassword("SuperAdminPass!123")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	adminID, err := store.CreateAdmin(ctx, &models.Admin{
		Username:     "backup_admin",
		PasswordHash: passHash,
		Role:         models.RoleSuperAdmin,
		CustomPath:   "/mg-bak",
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	nodeID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID: "node-bak-1",
		Name:     "frankfurt-1",
		Host:     "198.51.100.25",
		NodeRole: models.NodeRoleMix,
		Status:   "online",
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inbID, err := store.CreateInbound(ctx, &models.Inbound{
		NodeID:       nodeID,
		Tag:          "wg-bak",
		Protocol:     "wireguard",
		Engine:       "kernel_wg",
		ListenPort:   51820,
		SettingsJSON: `{"address_cidr":"10.66.0.1/24"}`,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	clientID, err := store.CreateClient(ctx, &models.Client{
		AdminID:           adminID,
		InboundID:         inbID,
		EmailOrName:       "alice@mixgate.test",
		SubToken:          "subtok_alice_backup",
		ConfigJSON:        `{"assigned_ip":"10.66.0.2/32"}`,
		TrafficLimitBytes: 10737418240,
		TrafficUsedBytes:  2147483648,
		MaxDevices:        2,
		Enabled:           true,
	})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	if err := store.SetSetting(ctx, "sub_brand_title", "OriginalBrand", false); err != nil {
		t.Fatalf("set setting: %v", err)
	}

	customPass := "BackupVaultPass#2026"
	res, err := Create(ctx, store, customPass)
	if err != nil {
		t.Fatalf("create backup: %v", err)
	}
	if len(res.Data) <= headerLength+16 || string(res.Data[:len(magic)]) != magic {
		t.Fatalf("invalid .mgbak magic header")
	}
	if len(res.SHA256) != 64 {
		t.Fatalf("expected 64-char sha256, got %q", res.SHA256)
	}

	tampered := make([]byte, len(res.Data))
	copy(tampered, res.Data)
	tampered[len(tampered)-5] ^= 0xFF
	if err := Restore(ctx, store, customPass, tampered); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on tampered payload, got %v", err)
	}
	if err := Restore(ctx, store, "WrongPassphrase!123", res.Data); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on wrong passphrase, got %v", err)
	}
	if err := Restore(ctx, store, customPass, []byte("NOT_A_BACKUP")); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("expected ErrInvalidFormat on invalid header, got %v", err)
	}

	if err := store.SetSetting(ctx, "sub_brand_title", "MutatedAfterBackup", false); err != nil {
		t.Fatalf("mutate setting: %v", err)
	}
	if err := store.SoftDeleteClient(ctx, clientID); err != nil {
		t.Fatalf("delete client after backup: %v", err)
	}
	if _, err := store.GetClientByID(ctx, clientID); !errors.Is(err, database.ErrNotFound) {
		t.Fatalf("expected client to be deleted before restore")
	}

	if err := Restore(ctx, store, customPass, res.Data); err != nil {
		t.Fatalf("restore valid backup failed: %v", err)
	}

	restoredBrand := store.GetSettingOrDefault(ctx, "sub_brand_title", "")
	if restoredBrand != "OriginalBrand" {
		t.Fatalf("expected restored setting OriginalBrand, got %q", restoredBrand)
	}
	restoredClient, err := store.GetClientByID(ctx, clientID)
	if err != nil {
		t.Fatalf("expected restored client %d, got err %v", clientID, err)
	}
	if restoredClient.EmailOrName != "alice@mixgate.test" || restoredClient.TrafficUsedBytes != 2147483648 {
		t.Fatalf("unexpected restored client data: %+v", restoredClient)
	}

	masterRes, err := Create(ctx, store, "")
	if err != nil {
		t.Fatalf("create master-key backup: %v", err)
	}
	if err := Restore(ctx, store, "", masterRes.Data); err != nil {
		t.Fatalf("restore master-key backup: %v", err)
	}
}
