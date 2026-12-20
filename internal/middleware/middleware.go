package middleware

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"mixgate/internal/auth"
	"mixgate/internal/database"
	"mixgate/internal/models"
)

type contextKey string

const (
	ctxRouteAdminKey contextKey = "route_admin"
	ctxAuthAdminKey  contextKey = "auth_admin"
	ctxBasePathKey   contextKey = "base_path"
)

func RouteAdminFromContext(ctx context.Context) (*models.Admin, bool) {
	v, ok := ctx.Value(ctxRouteAdminKey).(*models.Admin)
	return v, ok && v != nil
}

func AuthAdminFromContext(ctx context.Context) (*models.Admin, bool) {
	v, ok := ctx.Value(ctxAuthAdminKey).(*models.Admin)
	return v, ok && v != nil
}

func BasePathFromContext(ctx context.Context) string {
	v, _ := ctx.Value(ctxBasePathKey).(string)
	return v
}

func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		next.ServeHTTP(w, r)
	})
}

func StrictDomainLock(store *database.Store, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if store != nil && strings.EqualFold(store.GetSettingOrDefault(r.Context(), "strict_domain_lock", "false"), "true") {
			panelDomain := strings.ToLower(strings.TrimSpace(store.GetSettingOrDefault(r.Context(), "panel_domain", "")))
			if panelDomain != "" {
				reqHost := strings.ToLower(strings.TrimSpace(r.Host))
				if h, _, err := net.SplitHostPort(reqHost); err == nil {
					reqHost = h
				}
				if reqHost != panelDomain {
					w.WriteHeader(http.StatusNotFound)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func DynamicPathRouter(store *database.Store, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawPath := r.URL.Path
		if r.Method == http.MethodPost && rawPath == "/api/enroll" {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method == http.MethodGet && rawPath == "/api/version" {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method == http.MethodGet && (strings.HasPrefix(rawPath, "/api/bootstrap/node/") || strings.HasPrefix(rawPath, "/api/bootstrap/mixel/")) {
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(rawPath, "/api/federation/") || rawPath == "/api/federation" {
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(rawPath, "/api/v1/") || rawPath == "/api/v1" || (r.Method == http.MethodGet && rawPath == "/api/openapi.json") {
			next.ServeHTTP(w, r)
			return
		}
		if rawPath == "" || rawPath == "/" {
			http.NotFound(w, r)
			return
		}

		trimmed := strings.TrimPrefix(rawPath, "/")
		segment, rest, hasSlash := strings.Cut(trimmed, "/")
		if segment == "" {
			http.NotFound(w, r)
			return
		}

		customPath := "/" + segment
		routeAdmin, err := store.GetAdminByCustomPath(r.Context(), customPath)
		if err != nil {
			http.NotFound(w, r)
			return
		}

		rewritten := "/"
		if hasSlash && rest != "" {
			rewritten = "/" + rest
		}

		reqCopy := r.Clone(r.Context())
		reqCopy.URL.Path = rewritten
		reqCopy.URL.RawPath = ""
		ctx := context.WithValue(reqCopy.Context(), ctxRouteAdminKey, routeAdmin)
		ctx = context.WithValue(ctx, ctxBasePathKey, customPath)
		next.ServeHTTP(w, reqCopy.WithContext(ctx))
	})
}

func RequireAuth(store *database.Store, authMgr *auth.Manager, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(auth.SessionCookieName)
		if err != nil || strings.TrimSpace(cookie.Value) == "" {
			writeJSONError(w, http.StatusUnauthorized, "authentication required")
			return
		}

		claims, err := authMgr.VerifyToken(cookie.Value)
		if err != nil {
			writeJSONError(w, http.StatusUnauthorized, "invalid or expired session")
			return
		}

		basePath := BasePathFromContext(r.Context())
		if basePath != "" && claims.CustomPath != basePath {
			writeJSONError(w, http.StatusForbidden, "session path mismatch")
			return
		}

		admin, err := store.GetAdminByID(r.Context(), claims.AdminID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				writeJSONError(w, http.StatusUnauthorized, "account no longer exists")
				return
			}
			writeJSONError(w, http.StatusInternalServerError, "failed to load account")
			return
		}

		if !admin.Enabled {
			writeJSONError(w, http.StatusForbidden, "account is disabled")
			return
		}

		if admin.ExpiresAt != nil && time.Now().UTC().After(*admin.ExpiresAt) {
			writeJSONError(w, http.StatusForbidden, "account has expired")
			return
		}

		if admin.Role != models.RoleSuperAdmin && store.GetSettingOrDefault(r.Context(), "panel_enabled", "true") == "false" {
			writeJSONError(w, http.StatusServiceUnavailable, "panel is temporarily disabled by super admin")
			return
		}

		ctx := context.WithValue(r.Context(), ctxAuthAdminKey, admin)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func RequireCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}

		cookie, err := r.Cookie(auth.CSRFCookieName)
		if err != nil || cookie.Value == "" {
			writeJSONError(w, http.StatusForbidden, "missing csrf cookie")
			return
		}
		headerVal := r.Header.Get(auth.CSRFHeaderName)
		if headerVal == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(headerVal)) != 1 {
			writeJSONError(w, http.StatusForbidden, "invalid csrf token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func RequireSuperAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		admin, ok := AuthAdminFromContext(r.Context())
		if !ok {
			writeJSONError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if admin.Role != models.RoleSuperAdmin {
			writeJSONError(w, http.StatusForbidden, "super admin privileges required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func RequirePermission(check func(models.AdminPermissions) bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		admin, ok := AuthAdminFromContext(r.Context())
		if !ok {
			writeJSONError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if admin.Role == models.RoleSuperAdmin || check(admin.Permissions) {
			next.ServeHTTP(w, r)
			return
		}
		writeJSONError(w, http.StatusForbidden, "insufficient permissions")
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func AuditMutations(store *database.Store, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		default:
			next.ServeHTTP(w, r)
			return
		}

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)

		var adminID *int64
		if admin, ok := AuthAdminFromContext(r.Context()); ok {
			id := admin.ID
			adminID = &id
		} else if routeAdmin, ok := RouteAdminFromContext(r.Context()); ok {
			id := routeAdmin.ID
			adminID = &id
		}

		_ = store.InsertAuditLog(
			r.Context(),
			adminID,
			r.Method+" "+r.URL.Path,
			"http_api",
			r.URL.Path,
			auth.ClientIP(r),
			map[string]any{
				"method": r.Method,
				"path":   r.URL.Path,
				"status": rec.status,
			},
		)
	})
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": msg,
	})
}
