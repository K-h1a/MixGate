package publicapi

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestVerifyWebhookSignatureAndReplayProtection(t *testing.T) {
	secret := "whsec_replay_test_secret_2026"
	body := []byte(`{"event":"client.created","title":"Client Created"}`)
	now := time.Unix(1735689600, 0).UTC()
	eventID := "550e8400-e29b-41d4-a716-446655440000"
	sig := SignPayloadV2(secret, now.Unix(), eventID, body)

	cache := NewWebhookReplayCache(100, 10*time.Minute)

	if err := VerifyWebhookSignature(secret, now.Unix(), eventID, sig, body, cache, now); err != nil {
		t.Fatalf("expected valid webhook signature to pass, got %v", err)
	}

	if err := VerifyWebhookSignature(secret, now.Unix(), eventID, sig, body, cache, now.Add(30*time.Second)); !errors.Is(err, ErrWebhookReplay) {
		t.Fatalf("expected ErrWebhookReplay on duplicate eventID, got %v", err)
	}

	expiredTS := now.Add(-6 * time.Minute).Unix()
	expiredEventID := "550e8400-e29b-41d4-a716-446655440001"
	expiredSig := SignPayloadV2(secret, expiredTS, expiredEventID, body)
	if err := VerifyWebhookSignature(secret, expiredTS, expiredEventID, expiredSig, body, cache, now); !errors.Is(err, ErrWebhookTimestampSkew) {
		t.Fatalf("expected ErrWebhookTimestampSkew for old timestamp, got %v", err)
	}

	futureTS := now.Add(6 * time.Minute).Unix()
	futureEventID := "550e8400-e29b-41d4-a716-446655440002"
	futureSig := SignPayloadV2(secret, futureTS, futureEventID, body)
	if err := VerifyWebhookSignature(secret, futureTS, futureEventID, futureSig, body, cache, now); !errors.Is(err, ErrWebhookTimestampSkew) {
		t.Fatalf("expected ErrWebhookTimestampSkew for future timestamp, got %v", err)
	}

	badSigEventID := "550e8400-e29b-41d4-a716-446655440003"
	if err := VerifyWebhookSignature(secret, now.Unix(), badSigEventID, "sha256=deadbeef", body, cache, now); !errors.Is(err, ErrWebhookSignature) {
		t.Fatalf("expected ErrWebhookSignature for wrong signature, got %v", err)
	}

	bounded := NewWebhookReplayCache(5, 10*time.Minute)
	for i := 0; i < 20; i++ {
		if !bounded.CheckAndMark(fmt.Sprintf("ev-%d", i), now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("expected unique event ev-%d to succeed", i)
		}
		if bounded.Len() > 5 {
			t.Fatalf("replay cache exceeded maxEntries=5: got %d", bounded.Len())
		}
	}
}
