package auth

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const DefaultMaxRateLimitRecords = 10000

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
	maxRecords  int
	records     map[string]*attemptRecord
	lastSweep   time.Time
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
	now := time.Now()
	return &RateLimiter{
		maxAttempts: maxAttempts,
		window:      window,
		banDuration: banDuration,
		maxRecords:  DefaultMaxRateLimitRecords,
		records:     make(map[string]*attemptRecord),
		lastSweep:   now,
		nowFunc:     time.Now,
	}
}

func (rl *RateLimiter) SetClock(fn func() time.Time) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.nowFunc = fn
	rl.lastSweep = fn()
}

func (rl *RateLimiter) SetMaxRecords(max int) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if max > 0 {
		rl.maxRecords = max
	}
}

func (rl *RateLimiter) Len() int {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return len(rl.records)
}

func (rl *RateLimiter) sweepLocked(now time.Time) {
	for ip, rec := range rl.records {
		if !rec.bannedUntil.IsZero() {
			if !now.Before(rec.bannedUntil) {
				delete(rl.records, ip)
			}
		} else if now.Sub(rec.firstFailed) > rl.window {
			delete(rl.records, ip)
		}
	}
	rl.lastSweep = now
}

func (rl *RateLimiter) evictOldestLocked() {
	var oldestIP string
	var oldestTime time.Time
	first := true
	for ip, rec := range rl.records {
		if first || rec.firstFailed.Before(oldestTime) {
			oldestIP = ip
			oldestTime = rec.firstFailed
			first = false
		}
	}
	if oldestIP != "" {
		delete(rl.records, oldestIP)
	}
}

func (rl *RateLimiter) IsBlocked(ip string) (bool, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.nowFunc()
	if now.Sub(rl.lastSweep) >= rl.window {
		rl.sweepLocked(now)
	}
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
	if now.Sub(rl.lastSweep) >= rl.window || len(rl.records) >= rl.maxRecords {
		rl.sweepLocked(now)
	}
	rec, ok := rl.records[ip]
	if !ok || now.Sub(rec.firstFailed) > rl.window {
		if !ok && len(rl.records) >= rl.maxRecords {
			rl.evictOldestLocked()
		}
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
