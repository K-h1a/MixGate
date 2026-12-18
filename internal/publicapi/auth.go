package publicapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/models"
)

const (
	ScopeInfoRead      = "info:read"
	ScopeClientsRead   = "clients:read"
	ScopeClientsWrite  = "clients:write"
	ScopeInboundsRead  = "inbounds:read"
	ScopeNodesRead     = "nodes:read"
	ScopeTunnelsRead   = "tunnels:read"
	ScopeAdminsWrite   = "admins:write"
	KeyPrefix          = "mgapi_"
	lastUsedTouchEvery = 30 * time.Second
)

var AllScopes = []string{
	ScopeInfoRead,
	ScopeClientsRead,
	ScopeClientsWrite,
	ScopeInboundsRead,
	ScopeNodesRead,
	ScopeTunnelsRead,
	ScopeAdminsWrite,
}

func IsValidScope(scope string) bool {
	for _, s := range AllScopes {
		if s == scope {
			return true
		}
	}
	return false
}

type principal struct {
	key   *models.APIKey
	admin *models.Admin
}

func (p *principal) isSuper() bool {
	return p.admin.Role == models.RoleSuperAdmin
}

func (p *principal) hasScope(scope string) bool {
	for _, s := range p.key.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

func (p *principal) allowsNode(nodeID int64) bool {
	if p.isSuper() || len(p.admin.Permissions.AllowedNodes) == 0 {
		return true
	}
	for _, id := range p.admin.Permissions.AllowedNodes {
		if id == nodeID {
			return true
		}
	}
	return false
}

func (p *principal) allowsInbound(inb *models.Inbound) bool {
	if p.isSuper() {
		return true
	}
	if !p.allowsNode(inb.NodeID) {
		return false
	}
	if len(p.admin.Permissions.AllowedInbounds) == 0 {
		return true
	}
	for _, id := range p.admin.Permissions.AllowedInbounds {
		if id == inb.ID {
			return true
		}
	}
	return false
}

type bucket struct {
	tokens float64
	last   time.Time
}

type rateLimiter struct {
	mu      sync.Mutex
	buckets map[int64]*bucket
	touched map[int64]time.Time
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{buckets: make(map[int64]*bucket), touched: make(map[int64]time.Time)}
}

func (r *rateLimiter) allow(keyID int64, rpm int, now time.Time) (bool, time.Duration) {
	if rpm <= 0 {
		rpm = 120
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.buckets[keyID]
	capacity := float64(rpm)
	if !ok {
		b = &bucket{tokens: capacity, last: now}
		r.buckets[keyID] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	b.tokens += elapsed * capacity / 60.0
	if b.tokens > capacity {
		b.tokens = capacity
	}
	b.last = now
	if b.tokens < 1 {
		wait := time.Duration((1-b.tokens)/(capacity/60.0)*float64(time.Second)) + time.Second
		return false, wait
	}
	b.tokens--
	return true, 0
}

func (r *rateLimiter) shouldTouch(keyID int64, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if last, ok := r.touched[keyID]; ok && now.Sub(last) < lastUsedTouchEvery {
		return false
	}
	r.touched[keyID] = now
	return true
}

func extractKey(r *http.Request) string {
	if v := strings.TrimSpace(r.Header.Get("X-API-Key")); v != "" {
		return v
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authz) > 7 && strings.EqualFold(authz[:7], "bearer ") {
		return strings.TrimSpace(authz[7:])
	}
	return ""
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code string, msg string) {
	writeJSON(w, status, map[string]any{"error": msg, "code": code})
}

type handlerFunc func(w http.ResponseWriter, r *http.Request, p *principal)

func (h *Handler) panelEnabled(ctx context.Context) bool {
	return h.deps.Store.GetSettingOrDefault(ctx, "panel_enabled", "true") != "false"
}

func (h *Handler) authenticate(scope string, next handlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if !h.panelEnabled(ctx) {
			writeError(w, http.StatusServiceUnavailable, "panel_disabled", "the panel is currently disabled")
			return
		}
		raw := extractKey(r)
		if raw == "" || !strings.HasPrefix(raw, KeyPrefix) {
			writeError(w, http.StatusUnauthorized, "missing_api_key", "provide X-API-Key or Authorization: Bearer mgapi_...")
			return
		}
		key, err := h.deps.Store.GetAPIKeyByHash(ctx, crypto.SHA256Hex(raw))
		if err != nil {
			if err == database.ErrNotFound {
				writeError(w, http.StatusUnauthorized, "invalid_api_key", "invalid API key")
				return
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "failed to verify API key")
			return
		}
		now := time.Now().UTC()
		if !key.Enabled {
			writeError(w, http.StatusForbidden, "key_disabled", "API key is disabled")
			return
		}
		if key.ExpiresAt != nil && now.After(*key.ExpiresAt) {
			writeError(w, http.StatusForbidden, "key_expired", "API key has expired")
			return
		}
		admin, err := h.deps.Store.GetAdminByID(ctx, key.AdminID)
		if err != nil || !admin.Enabled {
			writeError(w, http.StatusForbidden, "owner_disabled", "API key owner is disabled")
			return
		}
		if admin.ExpiresAt != nil && now.After(*admin.ExpiresAt) {
			writeError(w, http.StatusForbidden, "owner_expired", "API key owner account has expired")
			return
		}
		if ok, wait := h.limiter.allow(key.ID, key.RateLimitRPM, now); !ok {
			secs := int(wait.Seconds())
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", itoa(secs))
			writeError(w, http.StatusTooManyRequests, "rate_limited", "rate limit exceeded")
			return
		}
		p := &principal{key: key, admin: admin}
		if scope != "" && !p.hasScope(scope) {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":          "API key lacks the required scope",
				"code":           "insufficient_scope",
				"required_scope": scope,
			})
			return
		}
		if h.limiter.shouldTouch(key.ID, now) {
			_ = h.deps.Store.TouchAPIKeyUsed(ctx, key.ID)
		}
		next(w, r, p)
	}
}
