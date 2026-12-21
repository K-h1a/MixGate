package auth

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"mixgate/internal/models"

	"github.com/golang-jwt/jwt/v5"
)

const (
	SessionCookieName = "mg_session"
	CSRFCookieName    = "mg_csrf"
	CSRFHeaderName    = "X-CSRF-Token"
)

type Claims struct {
	AdminID    int64  `json:"aid"`
	Username   string `json:"usr"`
	Role       string `json:"role"`
	CustomPath string `json:"path"`
	jwt.RegisteredClaims
}

type Manager struct {
	secret        []byte
	ttl           time.Duration
	secureCookies bool
}

func NewManager(secret string, ttl time.Duration, secureCookies bool) (*Manager, error) {
	if len(secret) < 32 {
		return nil, errors.New("jwt secret must be at least 32 characters")
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	return &Manager{
		secret:        []byte(secret),
		ttl:           ttl,
		secureCookies: secureCookies,
	}, nil
}

func (m *Manager) IssueToken(admin *models.Admin) (string, error) {
	now := time.Now().UTC()
	claims := Claims{
		AdminID:    admin.ID,
		Username:   admin.Username,
		Role:       admin.Role,
		CustomPath: admin.CustomPath,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   fmt.Sprintf("%d", admin.ID),
			Issuer:    "mixgate",
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(m.ttl)),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString(m.secret)
	if err != nil {
		return "", fmt.Errorf("sign jwt: %w", err)
	}
	return signed, nil
}

func (m *Manager) VerifyToken(tokenStr string) (*Claims, error) {
	parsed, err := jwt.ParseWithClaims(tokenStr, &Claims{}, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return m.secret, nil
	})
	if err != nil {
		return nil, fmt.Errorf("verify jwt: %w", err)
	}
	claims, ok := parsed.Claims.(*Claims)
	if !ok || !parsed.Valid {
		return nil, errors.New("invalid jwt claims")
	}
	return claims, nil
}

func isHTTPSRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))
	if idx := strings.IndexByte(proto, ','); idx >= 0 {
		proto = strings.TrimSpace(proto[:idx])
	}
	return strings.EqualFold(proto, "https")
}

func (m *Manager) cookieSecure(r *http.Request) bool {
	return m.secureCookies || isHTTPSRequest(r)
}

func (m *Manager) SetSessionCookie(w http.ResponseWriter, token string, path string) {
	m.SetSessionCookieForRequest(w, nil, token, path)
}

func (m *Manager) SetSessionCookieForRequest(w http.ResponseWriter, r *http.Request, token string, path string) {
	if path == "" {
		path = "/"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     path,
		HttpOnly: true,
		Secure:   m.cookieSecure(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(m.ttl.Seconds()),
	})
}

func (m *Manager) ClearSessionCookie(w http.ResponseWriter, path string) {
	m.ClearSessionCookieForRequest(w, nil, path)
}

func (m *Manager) ClearSessionCookieForRequest(w http.ResponseWriter, r *http.Request, path string) {
	if path == "" {
		path = "/"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     path,
		HttpOnly: true,
		Secure:   m.cookieSecure(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

func (m *Manager) SetCSRFCookie(w http.ResponseWriter, token string, path string) {
	m.SetCSRFCookieForRequest(w, nil, token, path)
}

func (m *Manager) SetCSRFCookieForRequest(w http.ResponseWriter, r *http.Request, token string, path string) {
	if path == "" {
		path = "/"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CSRFCookieName,
		Value:    token,
		Path:     path,
		HttpOnly: false,
		Secure:   m.cookieSecure(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(m.ttl.Seconds()),
	})
}

func (m *Manager) ClearCSRFCookie(w http.ResponseWriter, path string) {
	m.ClearCSRFCookieForRequest(w, nil, path)
}

func (m *Manager) ClearCSRFCookieForRequest(w http.ResponseWriter, r *http.Request, path string) {
	if path == "" {
		path = "/"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CSRFCookieName,
		Value:    "",
		Path:     path,
		HttpOnly: false,
		Secure:   m.cookieSecure(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}
