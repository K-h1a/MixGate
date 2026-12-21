package subserver

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"mixgate/internal/auth"
	"mixgate/internal/config"
	"mixgate/internal/database"
	"mixgate/internal/models"
	"mixgate/internal/tlsmgr"
)

type Exporter interface {
	ExportClient(ctx context.Context, client *models.Client) ([]models.ExportedConfigItem, error)
}

type Options struct {
	Host     string
	Port     int
	Store    *database.Store
	Config   *config.Config
	Exporter Exporter
	TLS      *tls.Config
}

type Server struct {
	httpServer *http.Server
	store      *database.Store
	cfg        *config.Config
	exporter   Exporter
	tlsConfig  *tls.Config
	port       int
	misses     *missLimiter
}

const defaultMaxMissRecords = 10000

type missLimiter struct {
	mu         sync.Mutex
	window     time.Duration
	max        int
	maxRecords int
	records    map[string][]time.Time
	lastSweep  time.Time
	nowFunc    func() time.Time
}

func newMissLimiter(max int, window time.Duration) *missLimiter {
	return newMissLimiterWithCap(max, window, defaultMaxMissRecords)
}

func newMissLimiterWithCap(max int, window time.Duration, maxRecords int) *missLimiter {
	if max <= 0 {
		max = 30
	}
	if window <= 0 {
		window = time.Minute
	}
	if maxRecords <= 0 {
		maxRecords = defaultMaxMissRecords
	}
	now := time.Now()
	return &missLimiter{
		window:     window,
		max:        max,
		maxRecords: maxRecords,
		records:    make(map[string][]time.Time),
		lastSweep:  now,
		nowFunc:    time.Now,
	}
}

func (m *missLimiter) setClock(fn func() time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nowFunc = fn
	m.lastSweep = fn()
}

func (m *missLimiter) len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.records)
}

func (m *missLimiter) sweepLocked(now time.Time) {
	for ip, times := range m.records {
		kept := times[:0]
		for _, t := range times {
			if now.Sub(t) < m.window {
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 {
			delete(m.records, ip)
		} else {
			m.records[ip] = kept
		}
	}
	m.lastSweep = now
}

func (m *missLimiter) evictOldestLocked() {
	var oldestIP string
	var oldestTime time.Time
	first := true
	for ip, times := range m.records {
		var latest time.Time
		if len(times) > 0 {
			latest = times[len(times)-1]
		}
		if first || latest.Before(oldestTime) {
			oldestIP = ip
			oldestTime = latest
			first = false
		}
	}
	if oldestIP != "" {
		delete(m.records, oldestIP)
	}
}

func (m *missLimiter) blocked(ip string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowFunc()
	if now.Sub(m.lastSweep) >= m.window {
		m.sweepLocked(now)
	}
	times, ok := m.records[ip]
	if !ok {
		return false
	}
	kept := times[:0]
	for _, t := range times {
		if now.Sub(t) < m.window {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(m.records, ip)
		return false
	}
	m.records[ip] = kept
	return len(kept) >= m.max
}

func (m *missLimiter) record(ip string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowFunc()
	if now.Sub(m.lastSweep) >= m.window || len(m.records) >= m.maxRecords {
		m.sweepLocked(now)
	}
	if _, exists := m.records[ip]; !exists && len(m.records) >= m.maxRecords {
		m.evictOldestLocked()
	}
	times := m.records[ip]
	kept := times[:0]
	for _, t := range times {
		if now.Sub(t) < m.window {
			kept = append(kept, t)
		}
	}
	m.records[ip] = append(kept, now)
}

func New(opts Options) *Server {
	srv := &Server{
		store:     opts.Store,
		cfg:       opts.Config,
		exporter:  opts.Exporter,
		tlsConfig: opts.TLS,
		port:      opts.Port,
		misses:    newMissLimiter(30, time.Minute),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", srv.handleHealth)
	mux.HandleFunc("GET /sub/{token}", srv.handleSubscription)
	mux.HandleFunc("GET /sub/{token}/wg/{file}", srv.handleWireGuardDownload)
	mux.HandleFunc("GET /sub/{token}/ovpn", srv.handleOpenVPNDownload)
	mux.HandleFunc("GET /sub/{token}/json", srv.handleJSON)
	mux.HandleFunc("GET /sub/{token}/file/{index}", srv.handleFileDownload)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})

	srv.httpServer = &http.Server{
		Addr:              fmt.Sprintf("%s:%d", opts.Host, opts.Port),
		Handler:           subSecurityHeaders(srv.strictDomainMiddleware(mux)),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return srv
}

func (s *Server) strictDomainMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.store != nil && strings.EqualFold(s.store.GetSettingOrDefault(r.Context(), "strict_domain_lock", "false"), "true") {
			subDomain := strings.ToLower(strings.TrimSpace(s.store.GetSettingOrDefault(r.Context(), "sub_domain", "")))
			if subDomain == "" {
				subDomain = strings.ToLower(strings.TrimSpace(s.store.GetSettingOrDefault(r.Context(), "panel_domain", "")))
			}
			if subDomain != "" {
				reqHost := strings.ToLower(strings.TrimSpace(r.Host))
				if h, _, err := net.SplitHostPort(reqHost); err == nil {
					reqHost = h
				}
				if reqHost != subDomain {
					w.WriteHeader(http.StatusNotFound)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) Handler() http.Handler {
	return s.httpServer.Handler
}

func (s *Server) Start() error {
	if s.tlsConfig != nil {
		ln, err := net.Listen("tcp", s.httpServer.Addr)
		if err != nil {
			return err
		}
		return s.httpServer.Serve(tlsmgr.NewHTTPSRedirectListener(ln, s.tlsConfig))
	}
	return s.httpServer.ListenAndServe()
}

func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpServer.Shutdown(ctx)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":  "ok",
		"service": "mixgate-subserver",
	})
}

var vpnAppAgents = []string{
	"v2rayng", "hiddify", "streisand", "v2box", "shadowrocket", "nekobox", "nekoray", "happ",
	"clash", "sing-box", "singbox", "v2rayn", "v2rayu", "quantumult", "loon", "surge", "stash", "karing", "flclash", "mihomo",
}

func WantsVPNApp(r *http.Request) bool {
	switch strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format"))) {
	case "base64", "raw":
		return true
	case "html":
		return false
	}
	ua := strings.ToLower(r.UserAgent())
	for _, agent := range vpnAppAgents {
		if strings.Contains(ua, agent) {
			return true
		}
	}
	return !strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html")
}

func (s *Server) loadClient(w http.ResponseWriter, r *http.Request) (*models.Client, bool) {
	ip := auth.ClientIP(r)
	if s.misses.blocked(ip) {
		http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
		return nil, false
	}
	token := strings.TrimSpace(r.PathValue("token"))
	if token == "" || len(token) > 128 {
		s.misses.record(ip)
		http.NotFound(w, r)
		return nil, false
	}
	client, err := s.store.GetClientBySubToken(r.Context(), token)
	if err != nil {
		s.misses.record(ip)
		http.NotFound(w, r)
		return nil, false
	}
	return client, true
}

func (s *Server) exportItems(r *http.Request, client *models.Client) []models.ExportedConfigItem {
	if s.exporter == nil {
		return nil
	}
	items, err := s.exporter.ExportClient(r.Context(), client)
	if err != nil {
		return nil
	}
	return items
}

func serveable(status string) bool {
	return status == models.ClientStatusActive || status == models.ClientStatusOnHold
}

func userInfoHeader(c *models.Client) string {
	var expire int64
	if c.ExpiryTime != nil && !(c.OnHold && c.FirstConnectedAt == nil) {
		expire = c.ExpiryTime.Unix()
	}
	return fmt.Sprintf("upload=0; download=%d; total=%d; expire=%d", c.TrafficUsedBytes, c.TrafficLimitBytes, expire)
}

func (s *Server) handleSubscription(w http.ResponseWriter, r *http.Request) {
	client, ok := s.loadClient(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	view := LoadViewSettings(ctx, s.store)

	if !WantsVPNApp(r) {
		s.renderPage(w, r, client, view)
		return
	}

	title := view.BrandTitle
	if title == "" {
		title = client.EmailOrName
	}
	h := w.Header()
	h.Set("Subscription-Userinfo", userInfoHeader(client))
	h.Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte(title)))
	h.Set("Profile-Update-Interval", "12")
	h.Set("Support-Url", view.SupportURL)
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")

	lines := make([]string, 0)
	if serveable(client.Status(time.Now().UTC())) {
		for _, item := range s.exportItems(r, client) {
			if strings.TrimSpace(item.ShareURI) != "" {
				lines = append(lines, strings.TrimSpace(item.ShareURI))
			} else if isWireGuardItem(item) {
				if wgURI := wireGuardConfToURI(item); wgURI != "" {
					lines = append(lines, wgURI)
				}
			}
		}
	}
	body := strings.Join(lines, "\n")
	w.WriteHeader(http.StatusOK)
	if strings.EqualFold(r.URL.Query().Get("format"), "raw") {
		_, _ = w.Write([]byte(body))
		return
	}
	_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(body))))
}

func (s *Server) activeItems(w http.ResponseWriter, r *http.Request) (*models.Client, []models.ExportedConfigItem, bool) {
	client, ok := s.loadClient(w, r)
	if !ok {
		return nil, nil, false
	}
	if !serveable(client.Status(time.Now().UTC())) {
		http.Error(w, "subscription is not active", http.StatusForbidden)
		return nil, nil, false
	}
	return client, s.exportItems(r, client), true
}

func isWireGuardItem(item models.ExportedConfigItem) bool {
	return !item.IsRemote && strings.HasSuffix(strings.ToLower(item.Filename), ".conf")
}

func wireGuardConfToURI(item models.ExportedConfigItem) string {
	var privKey, pubKey, psk, address, endpoint, mtu string
	for _, rawLine := range strings.Split(item.Content, "\n") {
		line := strings.TrimSpace(rawLine)
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch key {
		case "privatekey":
			privKey = val
		case "publickey":
			pubKey = val
		case "presharedkey":
			psk = val
		case "address":
			address = val
		case "endpoint":
			endpoint = val
		case "mtu":
			mtu = val
		}
	}
	if privKey == "" || pubKey == "" || endpoint == "" {
		return ""
	}
	q := url.Values{}
	q.Set("publickey", pubKey)
	if address != "" {
		q.Set("address", address)
	}
	if mtu != "" {
		q.Set("mtu", mtu)
	}
	if psk != "" {
		q.Set("presharedkey", psk)
	}
	label := item.Label
	if label == "" {
		label = "WireGuard"
	}
	return fmt.Sprintf("wireguard://%s@%s?%s#%s", url.QueryEscape(privKey), endpoint, q.Encode(), url.PathEscape(label))
}

func isOpenVPNItem(item models.ExportedConfigItem) bool {
	return !item.IsRemote && strings.HasSuffix(strings.ToLower(item.Filename), ".ovpn")
}

func sanitizeAttachmentFilename(filename string) string {
	cleaned := strings.ReplaceAll(filename, "\\", "/")
	base := filepath.Base(strings.TrimSpace(cleaned))
	base = strings.NewReplacer("\r", "", "\n", "", `"`, "", "/", "", "\\", "").Replace(base)
	if base == "" || base == "." || base == ".." {
		return "download.txt"
	}
	return base
}

func sendAttachment(w http.ResponseWriter, filename string, contentType string, content string) {
	safeName := sanitizeAttachmentFilename(filename)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", safeName))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(content))
}

func (s *Server) handleWireGuardDownload(w http.ResponseWriter, r *http.Request) {
	_, items, ok := s.activeItems(w, r)
	if !ok {
		return
	}
	raw := strings.TrimSuffix(strings.ToLower(r.PathValue("file")), ".conf")
	index, err := strconv.Atoi(raw)
	if err != nil || index < 0 {
		http.NotFound(w, r)
		return
	}
	n := 0
	for _, item := range items {
		if !isWireGuardItem(item) {
			continue
		}
		if n == index {
			sendAttachment(w, item.Filename, "text/plain; charset=utf-8", item.Content)
			return
		}
		n++
	}
	http.NotFound(w, r)
}

func (s *Server) handleOpenVPNDownload(w http.ResponseWriter, r *http.Request) {
	_, items, ok := s.activeItems(w, r)
	if !ok {
		return
	}
	for _, item := range items {
		if isOpenVPNItem(item) {
			sendAttachment(w, item.Filename, "application/x-openvpn-profile", item.Content)
			return
		}
	}
	http.NotFound(w, r)
}

func (s *Server) handleFileDownload(w http.ResponseWriter, r *http.Request) {
	_, items, ok := s.activeItems(w, r)
	if !ok {
		return
	}
	index, err := strconv.Atoi(r.PathValue("index"))
	if err != nil || index < 0 || index >= len(items) {
		http.NotFound(w, r)
		return
	}
	item := items[index]
	sendAttachment(w, item.Filename, "application/octet-stream", item.Content)
}

func (s *Server) handleJSON(w http.ResponseWriter, r *http.Request) {
	client, ok := s.loadClient(w, r)
	if !ok {
		return
	}
	view := LoadViewSettings(r.Context(), s.store)
	now := time.Now().UTC()
	status := client.Status(now)
	base := BaseURL(r.Context(), s.store, s.cfg)
	subURL := base + "/sub/" + url.PathEscape(client.SubToken)

	configs := make([]map[string]any, 0)
	if serveable(status) {
		items := s.exportItems(r, client)
		wgIndex := 0
		for i, item := range items {
			entry := map[string]any{
				"label":     item.Label,
				"kind":      itemKind(item),
				"filename":  item.Filename,
				"content":   item.Content,
				"share_uri": item.ShareURI,
				"remote":    item.IsRemote,
			}
			if isWireGuardItem(item) {
				entry["download_url"] = fmt.Sprintf("%s/wg/%d.conf", subURL, wgIndex)
				wgIndex++
			} else if isOpenVPNItem(item) {
				entry["download_url"] = subURL + "/ovpn"
			} else if item.ShareURI == "" {
				entry["download_url"] = fmt.Sprintf("%s/file/%d", subURL, i)
			}
			configs = append(configs, entry)
		}
	}

	var expire int64
	if client.ExpiryTime != nil {
		expire = client.ExpiryTime.Unix()
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"name":            client.EmailOrName,
		"status":          status,
		"enabled":         client.Enabled,
		"online":          client.Online,
		"used_bytes":      client.TrafficUsedBytes,
		"total_bytes":     client.TrafficLimitBytes,
		"remaining_bytes": client.RemainingBytes(),
		"expire_unix":     expire,
		"remaining_days":  client.RemainingDays(now),
		"on_hold":         client.OnHold && client.FirstConnectedAt == nil,
		"max_devices":     client.MaxDevices,
		"brand":           view.BrandTitle,
		"support_url":     view.SupportURL,
		"announcement":    view.Announcement,
		"theme":           view.Theme,
		"sub_url":         subURL,
		"configs":         configs,
	})
}

func subSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}
