package auth

import (
	"testing"
	"time"

	"mixgate/internal/models"
)

func TestJWTIssueAndVerify(t *testing.T) {
	mgr, err := NewManager("0123456789abcdef0123456789abcdef0123456789abcdef", time.Hour, false)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	admin := &models.Admin{
		ID:         42,
		Username:   "admin",
		Role:       models.RoleSuperAdmin,
		CustomPath: "/mg-a1b2c3",
	}

	token, err := mgr.IssueToken(admin)
	if err != nil {
		t.Fatalf("IssueToken failed: %v", err)
	}

	claims, err := mgr.VerifyToken(token)
	if err != nil {
		t.Fatalf("VerifyToken failed: %v", err)
	}
	if claims.AdminID != 42 || claims.Username != "admin" || claims.CustomPath != "/mg-a1b2c3" {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	otherMgr, _ := NewManager("fedcba9876543210fedcba9876543210fedcba9876543210", time.Hour, false)
	if _, err := otherMgr.VerifyToken(token); err == nil {
		t.Fatal("expected verification failure with wrong secret")
	}
}

func TestTOTPGenerateAndVerify(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret failed: %v", err)
	}
	now := time.Date(2026, 12, 17, 12, 0, 10, 0, time.UTC)
	code, err := GenerateTOTPCode(secret, now)
	if err != nil {
		t.Fatalf("GenerateTOTPCode failed: %v", err)
	}
	if len(code) != 6 {
		t.Fatalf("expected 6-digit code, got %q", code)
	}

	if !VerifyTOTPCode(secret, code, now) {
		t.Fatal("expected current TOTP code to verify")
	}
	if !VerifyTOTPCode(secret, code, now.Add(30*time.Second)) {
		t.Fatal("expected +1 step skew to verify")
	}
	if VerifyTOTPCode(secret, code, now.Add(120*time.Second)) {
		t.Fatal("expected expired TOTP code to fail")
	}
	if VerifyTOTPCode(secret, "000000", now) && code != "000000" {
		t.Fatal("expected wrong TOTP code to fail")
	}
}

func TestRateLimiterBanAndExpiry(t *testing.T) {
	rl := NewRateLimiter(5, 15*time.Minute, 15*time.Minute)
	current := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	rl.SetClock(func() time.Time { return current })

	ip := "198.51.100.25"
	for i := 1; i <= 4; i++ {
		banned, _ := rl.RecordFailure(ip)
		if banned {
			t.Fatalf("should not be banned on attempt %d", i)
		}
		if blocked, _ := rl.IsBlocked(ip); blocked {
			t.Fatalf("should not be blocked on attempt %d", i)
		}
	}

	banned, dur := rl.RecordFailure(ip)
	if !banned || dur != 15*time.Minute {
		t.Fatalf("expected 15m ban on 5th failure, got banned=%v dur=%v", banned, dur)
	}

	if blocked, remaining := rl.IsBlocked(ip); !blocked || remaining <= 0 {
		t.Fatalf("expected IP to be blocked, got blocked=%v remaining=%v", blocked, remaining)
	}

	current = current.Add(16 * time.Minute)
	if blocked, _ := rl.IsBlocked(ip); blocked {
		t.Fatal("expected ban to expire after 16 minutes")
	}

	rl.RecordFailure(ip)
	rl.Reset(ip)
	if blocked, _ := rl.IsBlocked(ip); blocked {
		t.Fatal("expected reset IP not to be blocked")
	}
}
