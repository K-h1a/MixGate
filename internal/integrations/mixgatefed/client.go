package mixgatefed

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"
)

type Config struct {
	BaseURL       string
	BasePath      string
	FederationKey string
	TLSMode       string
	PinnedSHA256  string
	Timeout       time.Duration
}

type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("mixgate federation error (%d): %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("mixgate federation error (%d)", e.StatusCode)
}

func (e *APIError) IsAuthError() bool {
	return e.StatusCode == http.StatusUnauthorized || e.StatusCode == http.StatusForbidden
}

type NodeSummary struct {
	ID            int64   `json:"id"`
	Name          string  `json:"name"`
	Host          string  `json:"host"`
	NodeRole      string  `json:"node_role"`
	Status        string  `json:"status"`
	CPUUsage      float64 `json:"cpu_usage"`
	RAMUsage      float64 `json:"ram_usage"`
	ActiveClients int     `json:"active_clients"`
}

type StatusResponse struct {
	Version         string        `json:"version"`
	PermissionLevel string        `json:"permission_level"`
	CPUUsage        float64       `json:"cpu_usage"`
	RAMUsage        float64       `json:"ram_usage"`
	OnlineClients   int           `json:"online_clients"`
	InboundCount    int           `json:"inbound_count"`
	Nodes           []NodeSummary `json:"nodes"`
}

type RemoteInbound struct {
	ID           int64  `json:"id"`
	NodeID       int64  `json:"node_id"`
	NodeName     string `json:"node_name"`
	NodeHost     string `json:"node_host"`
	Tag          string `json:"tag"`
	Protocol     string `json:"protocol"`
	Engine       string `json:"engine"`
	ListenPort   int    `json:"listen_port"`
	SettingsJSON string `json:"settings_json"`
	ClientCount  int64  `json:"client_count"`
	Enabled      bool   `json:"enabled"`
}

type RemoteClient struct {
	ID                int64   `json:"id"`
	InboundID         int64   `json:"inbound_id"`
	InboundTag        string  `json:"inbound_tag"`
	InboundProtocol   string  `json:"inbound_protocol"`
	NodeID            int64   `json:"node_id"`
	NodeName          string  `json:"node_name"`
	EmailOrName       string  `json:"email_or_name"`
	TrafficLimitBytes int64   `json:"traffic_limit_bytes"`
	TrafficUsedBytes  int64   `json:"traffic_used_bytes"`
	ExpiryTime        *string `json:"expiry_time"`
	OnHold            bool    `json:"on_hold"`
	Online            bool    `json:"online"`
	Enabled           bool    `json:"enabled"`
}

type ExportItem struct {
	Label    string `json:"label"`
	Filename string `json:"filename"`
	Content  string `json:"content"`
	ShareURI string `json:"share_uri,omitempty"`
}

type ClientExportResponse struct {
	Protocol   string       `json:"protocol"`
	Configs    []ExportItem `json:"configs"`
	PrimaryURI string       `json:"primary_uri"`
	QRPayload  string       `json:"qr_payload"`
	SubURL     string       `json:"sub_url"`
}

type RemoteHost struct {
	ID        string   `json:"id"`
	InboundID int64    `json:"inbound_id"`
	Remark    string   `json:"remark"`
	Address   string   `json:"address"`
	Port      int      `json:"port"`
	Security  string   `json:"security"`
	SNI       string   `json:"sni"`
	HTTPHost  string   `json:"http_host"`
	Path      string   `json:"path"`
	ALPN      []string `json:"alpn"`
	Enabled   bool     `json:"enabled"`
}

type CreateClientRequest struct {
	InboundID         int64  `json:"inbound_id"`
	EmailOrName       string `json:"email_or_name"`
	TrafficLimitBytes int64  `json:"traffic_limit_bytes"`
	ExpiryTime        string `json:"expiry_time,omitempty"`
	OnHold            bool   `json:"on_hold"`
	OnHoldDurationSec int64  `json:"on_hold_duration_sec"`
	MaxDevices        int    `json:"max_devices"`
	Enabled           *bool  `json:"enabled,omitempty"`
}

type UpdateClientRequest struct {
	EmailOrName       string `json:"email_or_name,omitempty"`
	TrafficLimitBytes *int64 `json:"traffic_limit_bytes,omitempty"`
	ExpiryTime        string `json:"expiry_time,omitempty"`
	OnHold            *bool  `json:"on_hold,omitempty"`
	OnHoldDurationSec *int64 `json:"on_hold_duration_sec,omitempty"`
	MaxDevices        *int   `json:"max_devices,omitempty"`
	Enabled           *bool  `json:"enabled,omitempty"`
}

type CreateInboundRequest struct {
	NodeID     int64           `json:"node_id"`
	Tag        string          `json:"tag"`
	Protocol   string          `json:"protocol"`
	ListenPort int             `json:"listen_port"`
	Settings   json.RawMessage `json:"settings,omitempty"`
	Enabled    *bool           `json:"enabled,omitempty"`
}

type CreateHostRequest struct {
	InboundID int64    `json:"inbound_id"`
	Remark    string   `json:"remark"`
	Address   string   `json:"address"`
	Port      int      `json:"port"`
	Security  string   `json:"security"`
	SNI       string   `json:"sni"`
	HTTPHost  string   `json:"http_host"`
	Path      string   `json:"path"`
	ALPN      []string `json:"alpn,omitempty"`
	Enabled   *bool    `json:"enabled,omitempty"`
}

type Client struct {
	baseURL       string
	federationKey string
	httpClient    *http.Client
}

func NormalizeSHA256(pin string) string {
	cleaned := strings.ToLower(strings.TrimSpace(pin))
	cleaned = strings.ReplaceAll(cleaned, ":", "")
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	return cleaned
}

func BuildTLSConfig(tlsMode string, pinnedSHA256 string) (*tls.Config, error) {
	mode := strings.ToLower(strings.TrimSpace(tlsMode))
	if mode == "" {
		mode = "verify"
	}
	switch mode {
	case "verify":
		return &tls.Config{
			MinVersion: tls.VersionTLS12,
		}, nil
	case "skip":
		return &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
		}, nil
	case "pin":
		expected := NormalizeSHA256(pinnedSHA256)
		if len(expected) != 64 {
			return nil, errors.New("tls_mode pin requires a 64-character SHA-256 hex fingerprint")
		}
		if _, err := hex.DecodeString(expected); err != nil {
			return nil, errors.New("invalid pinned_sha256 hex digest")
		}
		return &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return errors.New("peer presented no TLS certificates")
				}
				sum := sha256.Sum256(rawCerts[0])
				actual := hex.EncodeToString(sum[:])
				if actual != expected {
					return fmt.Errorf("TLS certificate SHA-256 mismatch: expected %s, got %s", expected, actual)
				}
				return nil
			},
		}, nil
	default:
		return nil, fmt.Errorf("unsupported tls_mode: %s", tlsMode)
	}
}

func IsBlockedSSRFIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || !ip.IsGlobalUnicast() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 169 && ip4[1] == 254 {
			return true
		}
		if ip4[0] == 0 {
			return true
		}
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
	}
	return false
}

func ValidateRemotePanelURL(rawURL string) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return errors.New("base_url is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid base_url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported base_url scheme %q (only http and https are allowed)", u.Scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return errors.New("base_url must contain a valid host")
	}
	if ip := net.ParseIP(host); ip != nil && IsBlockedSSRFIP(ip) {
		return fmt.Errorf("base_url host %q is blocked by SSRF policy", host)
	}
	return nil
}

func NewSSRFSafeDialer(timeout time.Duration) *net.Dialer {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control: func(_ string, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("invalid dial address: %w", err)
			}
			ip := net.ParseIP(host)
			if ip == nil || IsBlockedSSRFIP(ip) {
				return fmt.Errorf("connection to %q blocked by SSRF policy", host)
			}
			return nil
		},
	}
}

func NewClient(cfg Config) (*Client, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if err := ValidateRemotePanelURL(base); err != nil {
		return nil, err
	}
	bp := strings.Trim(strings.TrimSpace(cfg.BasePath), "/")
	if bp != "" {
		base = base + "/" + bp
	}

	tlsCfg, err := BuildTLSConfig(cfg.TLSMode, cfg.PinnedSHA256)
	if err != nil {
		return nil, err
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 12 * time.Second
	}

	safeDialer := NewSSRFSafeDialer(timeout)
	transport := &http.Transport{
		DialContext:         safeDialer.DialContext,
		TLSClientConfig:     tlsCfg,
		MaxIdleConns:        10,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 8 * time.Second,
	}

	return &Client{
		baseURL:       base,
		federationKey: strings.TrimSpace(cfg.FederationKey),
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   timeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *Client) doJSON(ctx context.Context, method string, endpoint string, body any, out any) error {
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+endpoint, bodyReader)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.federationKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.federationKey)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode >= 400 {
		var errPayload struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(rawResp, &errPayload)
		msg := errPayload.Error
		if msg == "" {
			msg = strings.TrimSpace(string(rawResp))
		}
		return &APIError{StatusCode: resp.StatusCode, Message: msg}
	}
	if out != nil && len(bytes.TrimSpace(rawResp)) > 0 {
		if err := json.Unmarshal(rawResp, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

func (c *Client) GetStatus(ctx context.Context) (*StatusResponse, error) {
	var res StatusResponse
	if err := c.doJSON(ctx, http.MethodGet, "/api/federation/status", nil, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) ListInbounds(ctx context.Context) ([]RemoteInbound, error) {
	var res struct {
		Inbounds []RemoteInbound `json:"inbounds"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/federation/inbounds", nil, &res); err != nil {
		return nil, err
	}
	if res.Inbounds == nil {
		return []RemoteInbound{}, nil
	}
	return res.Inbounds, nil
}

func (c *Client) CreateInbound(ctx context.Context, req CreateInboundRequest) (*RemoteInbound, error) {
	var res struct {
		Inbound RemoteInbound `json:"inbound"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/api/federation/inbounds", req, &res); err != nil {
		return nil, err
	}
	return &res.Inbound, nil
}

func (c *Client) UpdateInbound(ctx context.Context, id int64, req CreateInboundRequest) (*RemoteInbound, error) {
	var res struct {
		Inbound RemoteInbound `json:"inbound"`
	}
	if err := c.doJSON(ctx, http.MethodPatch, fmt.Sprintf("/api/federation/inbounds/%d", id), req, &res); err != nil {
		return nil, err
	}
	return &res.Inbound, nil
}

func (c *Client) DeleteInbound(ctx context.Context, id int64) error {
	return c.doJSON(ctx, http.MethodDelete, fmt.Sprintf("/api/federation/inbounds/%d", id), nil, nil)
}

func (c *Client) ListClients(ctx context.Context) ([]RemoteClient, error) {
	var res struct {
		Clients []RemoteClient `json:"clients"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/federation/clients", nil, &res); err != nil {
		return nil, err
	}
	if res.Clients == nil {
		return []RemoteClient{}, nil
	}
	return res.Clients, nil
}

func (c *Client) CreateClient(ctx context.Context, req CreateClientRequest) (*RemoteClient, error) {
	var res struct {
		Client RemoteClient `json:"client"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/api/federation/clients", req, &res); err != nil {
		return nil, err
	}
	return &res.Client, nil
}

func (c *Client) UpdateClient(ctx context.Context, id int64, req UpdateClientRequest) (*RemoteClient, error) {
	var res struct {
		Client RemoteClient `json:"client"`
	}
	if err := c.doJSON(ctx, http.MethodPatch, fmt.Sprintf("/api/federation/clients/%d", id), req, &res); err != nil {
		return nil, err
	}
	return &res.Client, nil
}

func (c *Client) ToggleClient(ctx context.Context, id int64) (bool, error) {
	var res struct {
		Enabled bool `json:"enabled"`
	}
	if err := c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/api/federation/clients/%d/toggle", id), nil, &res); err != nil {
		return false, err
	}
	return res.Enabled, nil
}

func (c *Client) ResetClientTraffic(ctx context.Context, id int64) error {
	return c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/api/federation/clients/%d/reset-traffic", id), nil, nil)
}

func (c *Client) DeleteClient(ctx context.Context, id int64) error {
	return c.doJSON(ctx, http.MethodDelete, fmt.Sprintf("/api/federation/clients/%d", id), nil, nil)
}

func (c *Client) ExportClient(ctx context.Context, id int64) (*ClientExportResponse, error) {
	var res ClientExportResponse
	if err := c.doJSON(ctx, http.MethodGet, fmt.Sprintf("/api/federation/clients/%d/export", id), nil, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) ListHosts(ctx context.Context) ([]RemoteHost, error) {
	var res struct {
		Hosts []RemoteHost `json:"hosts"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/federation/hosts", nil, &res); err != nil {
		return nil, err
	}
	if res.Hosts == nil {
		return []RemoteHost{}, nil
	}
	return res.Hosts, nil
}

func (c *Client) CreateHost(ctx context.Context, req CreateHostRequest) (*RemoteHost, error) {
	var res struct {
		Host RemoteHost `json:"host"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/api/federation/hosts", req, &res); err != nil {
		return nil, err
	}
	return &res.Host, nil
}

func (c *Client) UpdateHost(ctx context.Context, id string, req CreateHostRequest) (*RemoteHost, error) {
	var res struct {
		Host RemoteHost `json:"host"`
	}
	if err := c.doJSON(ctx, http.MethodPatch, "/api/federation/hosts/"+id, req, &res); err != nil {
		return nil, err
	}
	return &res.Host, nil
}

func (c *Client) DeleteHost(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodDelete, "/api/federation/hosts/"+id, nil, nil)
}
