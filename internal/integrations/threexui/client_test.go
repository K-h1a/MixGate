package threexui

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"mixgate/internal/integrations/mixgatefed"
)

func newTestClient(cfg Config) (*Client, error) {
	baseURL, baseHost, err := SanitizeBaseURL(cfg.BaseURL, cfg.BasePath)
	if err != nil {
		return nil, err
	}
	tlsCfg, err := mixgatefed.BuildTLSConfig(cfg.TLSMode, cfg.PinnedSHA256)
	if err != nil {
		return nil, err
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 12 * time.Second
	}
	if cfg.APIGeneration == "" {
		cfg.APIGeneration = GenAuto
	}
	if cfg.RetryBaseWait <= 0 {
		cfg.RetryBaseWait = 150 * time.Millisecond
	}
	client := &Client{
		cfg:      cfg,
		baseURL:  baseURL,
		baseHost: baseHost,
		httpClient: &http.Client{
			Transport: &http.Transport{TLSClientConfig: tlsCfg},
			Jar:       jar,
			Timeout:   cfg.Timeout,
		},
	}
	if cfg.APIGeneration == GenV3Modern || cfg.APIGeneration == GenV2Legacy {
		client.detectedGen = cfg.APIGeneration
	}
	return client, nil
}

func TestSanitizeBaseURL(t *testing.T) {
	u, host, err := SanitizeBaseURL("https://panel.example.com:2053/secret/panel/", "/secret/panel")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if u != "https://panel.example.com:2053/secret" {
		t.Fatalf("expected sanitized url https://panel.example.com:2053/secret, got %s", u)
	}
	if host != "panel.example.com" {
		t.Fatalf("expected host panel.example.com, got %s", host)
	}

	u2, _, err := SanitizeBaseURL("https://1.2.3.4:2053/", "/custom/panel/")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if u2 != "https://1.2.3.4:2053/custom" {
		t.Fatalf("expected https://1.2.3.4:2053/custom, got %s", u2)
	}
}

func TestThreeXUIV3ModernBearerCSRFAndTLSPin(t *testing.T) {
	var mu sync.Mutex
	var capturedAddPayload map[string]any
	csrfIssued := "csrf-v3-token-xyz"
	sessionCookie := "3xui_sess_v3"

	mux := http.NewServeMux()
	mux.HandleFunc("GET /secret/csrf-token", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"csrfToken": csrfIssued})
	})
	mux.HandleFunc("POST /secret/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-CSRF-Token") != csrfIssued {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["username"] != "admin" || body["password"] != "secret123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "3x-ui", Value: sessionCookie, Path: "/"})
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "msg": "ok"})
	})

	checkAuth := func(r *http.Request) bool {
		if r.Header.Get("Authorization") == "Bearer test-v3-bearer" {
			return true
		}
		if c, err := r.Cookie("3x-ui"); err == nil && c.Value == sessionCookie {
			return true
		}
		return false
	}

	mux.HandleFunc("GET /secret/panel/api/server/status", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"obj": map[string]any{
				"cpu":     24.5,
				"mem":     map[string]any{"current": 2048, "total": 4096},
				"xray":    map[string]any{"state": "running", "version": "25.3.6"},
				"version": "3.5.1",
			},
		})
	})

	mux.HandleFunc("GET /secret/panel/api/inbounds/list", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"obj": []map[string]any{
				{
					"id":       1,
					"remark":   "DE-Reality",
					"enable":   true,
					"port":     443,
					"protocol": "vless",
					"settings": `{"clients":[]}`,
				},
			},
		})
	})

	mux.HandleFunc("POST /secret/panel/api/clients/add", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		mu.Lock()
		capturedAddPayload = payload
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "msg": "created"})
	})

	mux.HandleFunc("GET /secret/panel/api/clients/traffic/{email}", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"obj": map[string]any{
				"id":        10,
				"inboundId": 1,
				"enable":    true,
				"email":     r.PathValue("email"),
				"up":        1024,
				"down":      2048,
				"total":     10737418240,
			},
		})
	})

	mux.HandleFunc("GET /secret/panel/api/clients/links/{email}", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		vmRaw, _ := json.Marshal(map[string]any{
			"v":    "2",
			"ps":   "test-vmess",
			"add":  "127.0.0.1",
			"port": "443",
			"id":   "11111111-1111-1111-1111-111111111111",
		})
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"obj": []string{
				"vless://11111111-1111-1111-1111-111111111111@127.0.0.1:443?type=tcp&security=reality#DE-Reality",
				"vmess://" + base64.StdEncoding.EncodeToString(vmRaw),
			},
		})
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	leafSum := sha256.Sum256(srv.Certificate().Raw)
	validPin := hex.EncodeToString(leafSum[:])
	badPin := strings.Repeat("0", 64)

	badPinClient, err := newTestClient(Config{
		BaseURL:      srv.URL,
		BasePath:     "/secret/panel",
		AuthMode:     "bearer_token",
		BearerToken:  "test-v3-bearer",
		TLSMode:      "pin",
		PinnedSHA256: badPin,
	})
	if err != nil {
		t.Fatalf("new bad pin client: %v", err)
	}
	if _, err := badPinClient.GetServerStatus(context.Background()); err == nil {
		t.Fatalf("expected TLS pin mismatch error, got nil")
	}

	bearerClient, err := newTestClient(Config{
		BaseURL:       srv.URL,
		BasePath:      "/secret/panel/",
		PublicHost:    "vpn.germany.example",
		AuthMode:      "bearer_token",
		BearerToken:   "test-v3-bearer",
		TLSMode:       "pin",
		PinnedSHA256:  validPin,
		APIGeneration: GenAuto,
	})
	if err != nil {
		t.Fatalf("new bearer client: %v", err)
	}

	st, err := bearerClient.GetServerStatus(context.Background())
	if err != nil {
		t.Fatalf("GetServerStatus failed: %v", err)
	}
	if st.CPU != 24.5 || st.RAMPercent() != 50.0 || st.Version != "3.5.1" {
		t.Fatalf("unexpected server status: %+v", st)
	}

	inbounds, err := bearerClient.ListInbounds(context.Background())
	if err != nil || len(inbounds) != 1 || inbounds[0].Remark != "DE-Reality" {
		t.Fatalf("unexpected inbounds: %+v, err=%v", inbounds, err)
	}

	bytesLimit := int64(10 * 1024 * 1024 * 1024)
	expiryMs := time.Now().Add(30 * 24 * time.Hour).UnixMilli()
	err = bearerClient.AddClient(context.Background(), 1, ClientSpec{
		ID:         "22222222-2222-2222-2222-222222222222",
		Email:      "alice@mixgate",
		Flow:       "xtls-rprx-vision",
		TotalGB:    bytesLimit,
		ExpiryTime: expiryMs,
		LimitIP:    2,
		Enable:     true,
		SubID:      "sub123",
	})
	if err != nil {
		t.Fatalf("AddClient v3 failed: %v", err)
	}

	mu.Lock()
	clientObj, _ := capturedAddPayload["client"].(map[string]any)
	mu.Unlock()
	if clientObj["id"] != "22222222-2222-2222-2222-222222222222" || clientObj["uuid"] != "22222222-2222-2222-2222-222222222222" {
		t.Fatalf("expected both id and uuid in v3 payload, got %+v", clientObj)
	}
	if int64(clientObj["totalGB"].(float64)) != bytesLimit {
		t.Fatalf("expected totalGB in bytes %d, got %v", bytesLimit, clientObj["totalGB"])
	}
	if int64(clientObj["expiryTime"].(float64)) != expiryMs {
		t.Fatalf("expected expiryTime in ms %d, got %v", expiryMs, clientObj["expiryTime"])
	}

	traffic, err := bearerClient.GetClientTraffic(context.Background(), "alice@mixgate")
	if err != nil || traffic.Up+traffic.Down != 3072 {
		t.Fatalf("unexpected client traffic: %+v, err=%v", traffic, err)
	}

	links, err := bearerClient.GetClientShareLinks(context.Background(), "alice@mixgate", nil)
	if err != nil || len(links) != 2 {
		t.Fatalf("expected 2 share links, got %+v, err=%v", links, err)
	}
	if !strings.Contains(links[0], "@vpn.germany.example:443") {
		t.Fatalf("expected 127.0.0.1 rewritten to vpn.germany.example, got %s", links[0])
	}
	vmDecoded, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(links[1], "vmess://"))
	if !strings.Contains(string(vmDecoded), `"add":"vpn.germany.example"`) {
		t.Fatalf("expected vmess host rewritten to vpn.germany.example, got %s", string(vmDecoded))
	}

	cookieClient, err := newTestClient(Config{
		BaseURL:      srv.URL,
		BasePath:     "/secret",
		AuthMode:     "cookie_login",
		Username:     "admin",
		Password:     "secret123",
		TLSMode:      "pin",
		PinnedSHA256: validPin,
	})
	if err != nil {
		t.Fatalf("new cookie client: %v", err)
	}
	if _, err := cookieClient.ListInbounds(context.Background()); err != nil {
		t.Fatalf("cookie login with CSRF failed: %v", err)
	}
}

func TestThreeXUIV2LegacyFallbackAndEmptyResponseReadAfterWrite(t *testing.T) {
	var mu sync.Mutex
	addClientCalls := 0
	resetCalls := 0
	delCalls := 0
	storedClients := make([]ClientSpec, 0)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "3x-ui", Value: "legacy_sess", Path: "/"})
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
	})

	mux.HandleFunc("POST /panel/api/inbounds/addClient", func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			ID       int64  `json:"id"`
			Settings string `json:"settings"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var inner struct {
			Clients []ClientSpec `json:"clients"`
		}
		if err := json.Unmarshal([]byte(payload.Settings), &inner); err != nil || len(inner.Clients) == 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		addClientCalls++
		storedClients = append(storedClients, inner.Clients...)
		callNum := addClientCalls
		mu.Unlock()

		if callNum == 1 {
			w.WriteHeader(http.StatusOK)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
	})

	mux.HandleFunc("GET /panel/api/inbounds/getClientTraffics/{email}", func(w http.ResponseWriter, r *http.Request) {
		email := r.PathValue("email")
		mu.Lock()
		defer mu.Unlock()
		for _, cl := range storedClients {
			if cl.Email == email {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"obj": map[string]any{
						"id":        1,
						"inboundId": 7,
						"enable":    cl.Enable,
						"email":     cl.Email,
						"up":        500,
						"down":      1500,
						"total":     cl.TotalGB,
					},
				})
				return
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": nil})
	})

	mux.HandleFunc("GET /panel/api/inbounds/get/{id}", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		settingsRaw, _ := json.Marshal(map[string]any{"clients": storedClients})
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"obj": map[string]any{
				"id":             7,
				"remark":         "Legacy-VLESS",
				"enable":         true,
				"port":           8443,
				"protocol":       "vless",
				"settings":       string(settingsRaw),
				"streamSettings": `{"network":"tcp","security":"none"}`,
			},
		})
	})

	mux.HandleFunc("POST /panel/api/inbounds/{id}/resetClientTraffic/{email}", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		resetCalls++
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
	})

	mux.HandleFunc("POST /panel/api/inbounds/{id}/delClient/{clientId}", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		delCalls++
		cid := r.PathValue("clientId")
		kept := make([]ClientSpec, 0, len(storedClients))
		for _, cl := range storedClients {
			if cl.ID != cid {
				kept = append(kept, cl)
			}
		}
		storedClients = kept
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	client, err := newTestClient(Config{
		BaseURL:       srv.URL,
		AuthMode:      "cookie_login",
		Username:      "admin",
		Password:      "admin",
		TLSMode:       "skip",
		APIGeneration: GenAuto,
		RetryBaseWait: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("new v2 client: %v", err)
	}

	err = client.AddClient(context.Background(), 7, ClientSpec{
		ID:      "33333333-3333-3333-3333-333333333333",
		Email:   "legacy-user",
		TotalGB: 5 * 1024 * 1024 * 1024,
		Enable:  true,
	})
	if err != nil {
		t.Fatalf("expected AddClient with empty response + read-after-write verify to succeed, got: %v", err)
	}

	mu.Lock()
	calls := addClientCalls
	count := len(storedClients)
	mu.Unlock()
	if calls != 1 || count != 1 {
		t.Fatalf("expected exactly 1 addClient call (no duplicate after read-after-write verify), got calls=%d count=%d", calls, count)
	}
	if client.DetectedGeneration() != GenV2Legacy {
		t.Fatalf("expected auto-detected generation v2_legacy, got %s", client.DetectedGeneration())
	}

	inb, err := client.GetInbound(context.Background(), 7)
	if err != nil {
		t.Fatalf("GetInbound failed: %v", err)
	}
	links, err := client.GetClientShareLinks(context.Background(), "legacy-user", inb)
	if err != nil || len(links) != 1 || !strings.HasPrefix(links[0], "vless://33333333-3333-3333-3333-333333333333@") {
		t.Fatalf("expected deterministic v2 fallback link, got %+v, err=%v", links, err)
	}

	if err := client.ResetClientTraffic(context.Background(), 7, "legacy-user"); err != nil {
		t.Fatalf("ResetClientTraffic v2 failed: %v", err)
	}
	if err := client.DeleteClient(context.Background(), 7, "33333333-3333-3333-3333-333333333333"); err != nil {
		t.Fatalf("DeleteClient v2 failed: %v", err)
	}
	mu.Lock()
	rc, dc := resetCalls, delCalls
	mu.Unlock()
	if rc != 1 || dc != 1 {
		t.Fatalf("expected 1 reset and 1 delete call on legacy routes, got reset=%d del=%d", rc, dc)
	}
}

func TestNewClientDoesNotFollowRedirects(t *testing.T) {
	targetReached := make(chan struct{}, 1)
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		targetReached <- struct{}{}
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer source.Close()

	client, err := NewClient(Config{
		BaseURL: "https://panel.example.com",
		TLSMode: "skip",
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	client.httpClient.Transport = http.DefaultTransport

	resp, err := client.httpClient.Get(source.URL)
	if err != nil {
		t.Fatalf("GET redirected endpoint: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusFound)
	}
	select {
	case <-targetReached:
		t.Fatal("redirect target should not be requested")
	default:
	}
}
