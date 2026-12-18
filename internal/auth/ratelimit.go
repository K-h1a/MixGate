package auth

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type attemptRecord struct {
	failures    int
	firstFailed time.Time
	bannedUntil time.Time
}

type RateLimiter struct {
	mu          sync.Mutex
	maxAttempts int
	window      time.Duration
	banDuration time.Duration
	records     map[string]*attemptRecord
	nowFunc     func() time.Time
}

func NewRateLimiter(maxAttempts int, window time.Duration, banDuration time.Duration) *RateLimiter {
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	if window <= 0 {
		window = 15 * time.Minute
	}
	if banDuration <= 0 {
		banDuration = 15 * time.Minute
	}
	return &RateLimiter{
		maxAttempts: maxAttempts,
		window:      window,
		banDuration: banDuration,
		records:     make(map[string]*attemptRecord),
		nowFunc:     time.Now,
	}
}

func (rl *RateLimiter) SetClock(fn func() time.Time) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.nowFunc = fn
}

func (rl *RateLimiter) IsBlocked(ip string) (bool, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.nowFunc()
	rec, ok := rl.records[ip]
	if !ok {
		return false, 0
	}
	if !rec.bannedUntil.IsZero() {
		if now.Before(rec.bannedUntil) {
			return true, rec.bannedUntil.Sub(now)
		}
		delete(rl.records, ip)
		return false, 0
	}
	if now.Sub(rec.firstFailed) > rl.window {
		delete(rl.records, ip)
	}
	return false, 0
}

func (rl *RateLimiter) RecordFailure(ip string) (bool, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.nowFunc()
	rec, ok := rl.records[ip]
	if !ok || now.Sub(rec.firstFailed) > rl.window {
		rec = &attemptRecord{
			failures:    0,
			firstFailed: now,
		}
		rl.records[ip] = rec
	}

	rec.failures++
	if rec.failures >= rl.maxAttempts {
		rec.bannedUntil = now.Add(rl.banDuration)
		return true, rl.banDuration
	}
	return false, 0
}

func (rl *RateLimiter) Reset(ip string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	delete(rl.records, ip)
}

func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}
