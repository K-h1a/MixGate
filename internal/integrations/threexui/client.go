package threexui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"mixgate/internal/auth"
	"mixgate/internal/integrations/mixgatefed"
)

const (
	GenAuto     = "auto"
	GenV3Modern = "v3_modern"
	GenV2Legacy = "v2_legacy"
)

var (
	ErrEmptyResponse = errors.New("3x-ui returned empty response body")
	ErrNotFound      = errors.New("3x-ui endpoint or resource not found")
)

type Config struct {
	BaseURL       string
	BasePath      string
	PublicHost    string
	AuthMode      string
	BearerToken   string
	Username      string
	Password      string
	TOTPSecret    string
	TLSMode       string
	PinnedSHA256  string
	APIGeneration string
	Timeout       time.Duration
	RetryBaseWait time.Duration
}

type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("3x-ui api error (%d): %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("3x-ui api error (%d)", e.StatusCode)
}

func (e *APIError) IsAuthError() bool {
	return e.StatusCode == http.StatusUnauthorized || e.StatusCode == http.StatusForbidden
}

type apiEnvelope struct {
	Success bool            `json:"success"`
	Msg     string          `json:"msg"`
	Obj     json.RawMessage `json:"obj"`
}

type ServerStatus struct {
	CPU float64 `json:"cpu"`
	Mem struct {
		Current uint64 `json:"current"`
		Total   uint64 `json:"total"`
	} `json:"mem"`
	Disk struct {
		Current uint64 `json:"current"`
		Total   uint64 `json:"total"`
	} `json:"disk"`
	NetIO struct {
		Up   uint64 `json:"up"`
		Down uint64 `json:"down"`
	} `json:"netIO"`
	Xray struct {
		State   string `json:"state"`
		Version string `json:"version"`
	} `json:"xray"`
	Uptime  uint64 `json:"uptime"`
	Version string `json:"version"`
}

func (s *ServerStatus) RAMPercent() float64 {
	if s.Mem.Total == 0 {
		return 0
	}
	return (float64(s.Mem.Current) / float64(s.Mem.Total)) * 100.0
}

type ClientTraffic struct {
	ID         int64  `json:"id"`
	InboundID  int64  `json:"inboundId"`
	Enable     bool   `json:"enable"`
	Email      string `json:"email"`
	Up         int64  `json:"up"`
	Down       int64  `json:"down"`
	ExpiryTime int64  `json:"expiryTime"`
	Total      int64  `json:"total"`
	UUID       string `json:"uuid"`
	SubID      string `json:"subId"`
}

type Inbound struct {
	ID             int64           `json:"id"`
	Up             int64           `json:"up"`
	Down           int64           `json:"down"`
	Total          int64           `json:"total"`
	Remark         string          `json:"remark"`
	Enable         bool            `json:"enable"`
	ExpiryTime     int64           `json:"expiryTime"`
	ClientStats    []ClientTraffic `json:"clientStats"`
	Listen         string          `json:"listen"`
	Port           int             `json:"port"`
	Protocol       string          `json:"protocol"`
	Settings       string          `json:"settings"`
	StreamSettings string          `json:"streamSettings"`
	Tag            string          `json:"tag"`
	Sniffing       string          `json:"sniffing"`
}

type ClientSpec struct {
	ID         string `json:"id"`
	UUID       string `json:"uuid,omitempty"`
	Email      string `json:"email"`
	Password   string `json:"password,omitempty"`
	Flow       string `json:"flow,omitempty"`
	TotalGB    int64  `json:"totalGB"`
	ExpiryTime int64  `json:"expiryTime"`
	LimitIP    int    `json:"limitIp"`
	Enable     bool   `json:"enable"`
	SubID      string `json:"subId"`
	TgID       string `json:"tgId"`
	Reset      int    `json:"reset,omitempty"`
}

type AddInboundRequest struct {
	Up             int64  `json:"up"`
	Down           int64  `json:"down"`
	Total          int64  `json:"total"`
	Remark         string `json:"remark"`
	Enable         bool   `json:"enable"`
	ExpiryTime     int64  `json:"expiryTime"`
	Listen         string `json:"listen"`
	Port           int    `json:"port"`
	Protocol       string `json:"protocol"`
	Settings       string `json:"settings"`
	StreamSettings string `json:"streamSettings"`
	Sniffing       string `json:"sniffing"`
}

type Client struct {
	cfg        Config
	baseURL    string
	baseHost   string
	httpClient *http.Client

	mu          sync.Mutex
	loggedIn    bool
	detectedGen string
}

func SanitizeBaseURL(rawURL string, rawBasePath string) (string, string, error) {
	trimmedURL := strings.TrimSpace(rawURL)
	if trimmedURL == "" {
		return "", "", errors.New("base_url is required")
	}
	if !strings.Contains(trimmedURL, "://") {
		trimmedURL = "https://" + trimmedURL
	}
	parsed, err := url.Parse(trimmedURL)
	if err != nil || parsed.Host == "" {
		return "", "", errors.New("invalid base_url")
	}

	cleanPath := stripTrailingPanel(parsed.Path)
	bp := stripTrailingPanel(rawBasePath)
	if bp != "" && !strings.HasSuffix(cleanPath, bp) {
		cleanPath = strings.TrimRight(cleanPath, "/") + "/" + strings.TrimLeft(bp, "/")
	}
	cleanPath = strings.TrimRight(cleanPath, "/")

	parsed.Path = cleanPath
	parsed.RawPath = ""
	parsed.RawQuery = ""
	parsed.Fragment = ""

	return strings.TrimRight(parsed.String(), "/"), parsed.Hostname(), nil
}

func stripTrailingPanel(p string) string {
	cleaned := strings.TrimSpace(p)
	cleaned = strings.TrimRight(cleaned, "/")
	for {
		lower := strings.ToLower(cleaned)
		if strings.HasSuffix(lower, "/panel/api") {
			cleaned = strings.TrimRight(cleaned[:len(cleaned)-len("/panel/api")], "/")
			continue
		}
		if strings.HasSuffix(lower, "/panel") {
			cleaned = strings.TrimRight(cleaned[:len(cleaned)-len("/panel")], "/")
			continue
		}
		if lower == "panel" {
			cleaned = ""
			break
		}
		break
	}
	if cleaned != "" && !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return cleaned
}

func NewClient(cfg Config) (*Client, error) {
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
		return nil, fmt.Errorf("init cookie jar: %w", err)
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	if cfg.RetryBaseWait <= 0 {
		cfg.RetryBaseWait = 150 * time.Millisecond
	}
	gen := strings.ToLower(strings.TrimSpace(cfg.APIGeneration))
	if gen == "" {
		gen = GenAuto
	}
	cfg.APIGeneration = gen

	if err := mixgatefed.ValidateRemotePanelURL(baseURL); err != nil {
		return nil, err
	}
	safeDialer := mixgatefed.NewSSRFSafeDialer(timeout)
	transport := &http.Transport{
		DialContext:         safeDialer.DialContext,
		TLSClientConfig:     tlsCfg,
		MaxIdleConns:        10,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 8 * time.Second,
	}

	c := &Client{
		cfg:      cfg,
		baseURL:  baseURL,
		baseHost: baseHost,
		httpClient: &http.Client{
			Transport: transport,
			Jar:       jar,
			Timeout:   timeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	if gen == GenV3Modern || gen == GenV2Legacy {
		c.detectedGen = gen
	}
	return c, nil
}

func (c *Client) BaseURL() string {
	return c.baseURL
}

func (c *Client) DetectedGeneration() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.detectedGen != "" {
		return c.detectedGen
	}
	return c.cfg.APIGeneration
}

func (c *Client) setDetectedGeneration(gen string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cfg.APIGeneration == GenAuto {
		c.detectedGen = gen
	}
}

func (c *Client) preferV2Legacy() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg.APIGeneration == GenV2Legacy || c.detectedGen == GenV2Legacy
}

func (c *Client) ensureCookieLogin(ctx context.Context, force bool) error {
	if c.cfg.AuthMode != "cookie_login" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loggedIn && !force {
		return nil
	}

	csrfToken := ""
	csrfReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/csrf-token", nil)
	if err == nil {
		csrfReq.Header.Set("Accept", "application/json")
		if csrfResp, err := c.httpClient.Do(csrfReq); err == nil {
			rawCSRF, _ := io.ReadAll(io.LimitReader(csrfResp.Body, 1<<20))
			_ = csrfResp.Body.Close()
			if csrfResp.StatusCode == http.StatusOK {
				csrfToken = extractCSRFToken(csrfResp.Header, rawCSRF)
				if c.cfg.APIGeneration == GenAuto {
					c.detectedGen = GenV3Modern
				}
			} else if csrfResp.StatusCode == http.StatusNotFound && c.cfg.APIGeneration == GenAuto && c.detectedGen == "" {
				c.detectedGen = GenV2Legacy
			}
		}
	}

	twoFactorCode := ""
	if strings.TrimSpace(c.cfg.TOTPSecret) != "" {
		if code, codeErr := auth.GenerateTOTPCode(strings.TrimSpace(c.cfg.TOTPSecret), time.Now().UTC()); codeErr == nil {
			twoFactorCode = code
		}
	}

	payload := map[string]string{
		"username":      c.cfg.Username,
		"password":      c.cfg.Password,
		"twoFactorCode": twoFactorCode,
	}
	rawBody, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	loginReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/login", bytes.NewReader(rawBody))
	if err != nil {
		return err
	}
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("Accept", "application/json")
	if csrfToken != "" {
		loginReq.Header.Set("X-CSRF-Token", csrfToken)
	}

	resp, err := c.httpClient.Do(loginReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return &APIError{StatusCode: resp.StatusCode, Message: "3x-ui login rejected"}
	}
	if resp.StatusCode >= 400 {
		return &APIError{StatusCode: resp.StatusCode, Message: strings.TrimSpace(string(rawResp))}
	}

	var env apiEnvelope
	if len(bytes.TrimSpace(rawResp)) > 0 && json.Unmarshal(rawResp, &env) == nil {
		if !env.Success {
			msg := env.Msg
			if msg == "" {
				msg = "invalid 3x-ui credentials"
			}
			return &APIError{StatusCode: http.StatusUnauthorized, Message: msg}
		}
	}

	c.loggedIn = true
	return nil
}

func extractCSRFToken(headers http.Header, body []byte) string {
	if h := strings.TrimSpace(headers.Get("X-CSRF-Token")); h != "" {
		return h
	}
	var obj map[string]any
	if json.Unmarshal(body, &obj) == nil {
		for _, k := range []string{"csrfToken", "csrf_token", "token", "obj"} {
			if v, ok := obj[k].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}

func (c *Client) doRequest(ctx context.Context, method string, endpoint string, body any) (json.RawMessage, error) {
	if c.cfg.AuthMode == "cookie_login" {
		if err := c.ensureCookieLogin(ctx, false); err != nil {
			return nil, err
		}
	}

	rawObj, err := c.doSingleRequest(ctx, method, endpoint, body)
	if err != nil && c.cfg.AuthMode == "cookie_login" {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.IsAuthError() {
			if loginErr := c.ensureCookieLogin(ctx, true); loginErr != nil {
				return nil, loginErr
			}
			return c.doSingleRequest(ctx, method, endpoint, body)
		}
	}
	return rawObj, err
}

func (c *Client) doSingleRequest(ctx context.Context, method string, endpoint string, body any) (json.RawMessage, error) {
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+endpoint, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.cfg.AuthMode != "cookie_login" && strings.TrimSpace(c.cfg.BearerToken) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(c.cfg.BearerToken))
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, ErrEmptyResponse
		}
		return nil, err
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, ErrEmptyResponse
		}
		return nil, err
	}

	if resp.StatusCode == http.StatusNotFound {
		return nil, ErrNotFound
	}
	if resp.StatusCode >= 400 {
		msg := strings.TrimSpace(string(rawResp))
		var env apiEnvelope
		if json.Unmarshal(rawResp, &env) == nil && env.Msg != "" {
			msg = env.Msg
		}
		return nil, &APIError{StatusCode: resp.StatusCode, Message: msg}
	}

	trimmed := bytes.TrimSpace(rawResp)
	if len(trimmed) == 0 {
		return nil, ErrEmptyResponse
	}

	var env apiEnvelope
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return nil, fmt.Errorf("decode 3x-ui envelope: %w", err)
	}
	if !env.Success {
		msg := env.Msg
		if msg == "" {
			msg = "3x-ui request returned success=false"
		}
		return nil, &APIError{StatusCode: http.StatusBadRequest, Message: msg}
	}
	return env.Obj, nil
}

func isRetryableEmpty(err error) bool {
	return errors.Is(err, ErrEmptyResponse) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

func (c *Client) retryWriteWithVerification(
	ctx context.Context,
	op func() error,
	verify func() (bool, error),
) error {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		err := op()
		if err == nil {
			return nil
		}
		if !isRetryableEmpty(err) {
			return err
		}
		lastErr = err
		if verify != nil {
			if ok, verifyErr := verify(); verifyErr == nil && ok {
				return nil
			}
		}
		if attempt < 2 {
			wait := c.cfg.RetryBaseWait * time.Duration(1<<attempt)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		}
	}
	return lastErr
}

func (c *Client) GetServerStatus(ctx context.Context) (*ServerStatus, error) {
	raw, err := c.doRequest(ctx, http.MethodGet, "/panel/api/server/status", nil)
	if err != nil {
		return nil, err
	}
	var st ServerStatus
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &st); err != nil {
			return nil, fmt.Errorf("decode server status: %w", err)
		}
	}
	return &st, nil
}

func (c *Client) ListInbounds(ctx context.Context) ([]Inbound, error) {
	raw, err := c.doRequest(ctx, http.MethodGet, "/panel/api/inbounds/list", nil)
	if err != nil {
		return nil, err
	}
	var list []Inbound
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, fmt.Errorf("decode inbounds list: %w", err)
		}
	}
	if list == nil {
		list = []Inbound{}
	}
	return list, nil
}

func (c *Client) ListInboundsSlim(ctx context.Context) ([]Inbound, error) {
	raw, err := c.doRequest(ctx, http.MethodGet, "/panel/api/inbounds/list/slim", nil)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return c.ListInbounds(ctx)
		}
		return nil, err
	}
	var list []Inbound
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, fmt.Errorf("decode slim inbounds: %w", err)
		}
	}
	if list == nil {
		list = []Inbound{}
	}
	return list, nil
}

func (c *Client) GetInbound(ctx context.Context, id int64) (*Inbound, error) {
	raw, err := c.doRequest(ctx, http.MethodGet, fmt.Sprintf("/panel/api/inbounds/get/%d", id), nil)
	if err != nil {
		return nil, err
	}
	var inb Inbound
	if err := json.Unmarshal(raw, &inb); err != nil {
		return nil, fmt.Errorf("decode inbound: %w", err)
	}
	return &inb, nil
}

func (c *Client) AddInbound(ctx context.Context, req AddInboundRequest) (*Inbound, error) {
	raw, err := c.doRequest(ctx, http.MethodPost, "/panel/api/inbounds/add", req)
	if err != nil {
		return nil, err
	}
	var inb Inbound
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &inb)
	}
	return &inb, nil
}

func (c *Client) GetOnlineClients(ctx context.Context) ([]string, error) {
	raw, err := c.doRequest(ctx, http.MethodPost, "/panel/api/inbounds/onlines", nil)
	if err != nil {
		return nil, err
	}
	var onlines []string
	if len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &onlines); err != nil {
			return nil, fmt.Errorf("decode online clients: %w", err)
		}
	}
	if onlines == nil {
		onlines = []string{}
	}
	return onlines, nil
}

func (c *Client) GetClientTraffic(ctx context.Context, email string) (*ClientTraffic, error) {
	escaped := url.PathEscape(email)
	if !c.preferV2Legacy() {
		raw, err := c.doRequest(ctx, http.MethodGet, "/panel/api/clients/traffic/"+escaped, nil)
		if err == nil {
			c.setDetectedGeneration(GenV3Modern)
			return parseClientTrafficObj(raw)
		}
		if !errors.Is(err, ErrNotFound) || c.cfg.APIGeneration == GenV3Modern {
			return nil, err
		}
		c.setDetectedGeneration(GenV2Legacy)
	}

	raw, err := c.doRequest(ctx, http.MethodGet, "/panel/api/inbounds/getClientTraffics/"+escaped, nil)
	if err != nil {
		return nil, err
	}
	return parseClientTrafficObj(raw)
}

func parseClientTrafficObj(raw json.RawMessage) (*ClientTraffic, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil, ErrNotFound
	}
	var ct ClientTraffic
	if err := json.Unmarshal(trimmed, &ct); err != nil {
		return nil, fmt.Errorf("decode client traffic: %w", err)
	}
	if ct.Email == "" && ct.ID == 0 {
		return nil, ErrNotFound
	}
	return &ct, nil
}

func (c *Client) AddClient(ctx context.Context, inboundID int64, spec ClientSpec) error {
	if spec.UUID == "" && spec.ID != "" {
		spec.UUID = spec.ID
	}
	if spec.ID == "" && spec.UUID != "" {
		spec.ID = spec.UUID
	}

	verify := func() (bool, error) {
		if spec.Email != "" {
			ct, err := c.GetClientTraffic(ctx, spec.Email)
			if err == nil && ct != nil && strings.EqualFold(ct.Email, spec.Email) {
				return true, nil
			}
		}
		inb, err := c.GetInbound(ctx, inboundID)
		if err != nil {
			return false, err
		}
		return inboundContainsClient(inb, spec.Email, spec.ID, spec.Password), nil
	}

	return c.retryWriteWithVerification(ctx, func() error {
		if !c.preferV2Legacy() {
			v3Payload := map[string]any{
				"client":     spec,
				"inboundIds": []int64{inboundID},
			}
			_, err := c.doRequest(ctx, http.MethodPost, "/panel/api/clients/add", v3Payload)
			if err == nil {
				c.setDetectedGeneration(GenV3Modern)
				return nil
			}
			if !errors.Is(err, ErrNotFound) || c.cfg.APIGeneration == GenV3Modern {
				return err
			}
			c.setDetectedGeneration(GenV2Legacy)
		}

		settingsBytes, err := json.Marshal(map[string]any{
			"clients": []ClientSpec{spec},
		})
		if err != nil {
			return err
		}
		v2Payload := map[string]any{
			"id":       inboundID,
			"settings": string(settingsBytes),
		}
		_, err = c.doRequest(ctx, http.MethodPost, "/panel/api/inbounds/addClient", v2Payload)
		return err
	}, verify)
}

func (c *Client) UpdateClient(ctx context.Context, inboundID int64, clientKey string, spec ClientSpec) error {
	if spec.UUID == "" && spec.ID != "" {
		spec.UUID = spec.ID
	}
	if spec.ID == "" && spec.UUID != "" {
		spec.ID = spec.UUID
	}

	verify := func() (bool, error) {
		inb, err := c.GetInbound(ctx, inboundID)
		if err != nil {
			return false, err
		}
		clients := ParseInboundClients(inb.Settings)
		for _, cl := range clients {
			if strings.EqualFold(cl.Email, spec.Email) || cl.ID == clientKey || cl.Password == clientKey {
				return cl.Enable == spec.Enable && cl.TotalGB == spec.TotalGB && cl.ExpiryTime == spec.ExpiryTime, nil
			}
		}
		return false, nil
	}

	return c.retryWriteWithVerification(ctx, func() error {
		if !c.preferV2Legacy() {
			v3Payload := map[string]any{
				"client":     spec,
				"inboundIds": []int64{inboundID},
			}
			_, err := c.doRequest(ctx, http.MethodPost, "/panel/api/clients/update/"+url.PathEscape(clientKey), v3Payload)
			if err == nil {
				c.setDetectedGeneration(GenV3Modern)
				return nil
			}
			if !errors.Is(err, ErrNotFound) || c.cfg.APIGeneration == GenV3Modern {
				return err
			}
			c.setDetectedGeneration(GenV2Legacy)
		}

		settingsBytes, err := json.Marshal(map[string]any{
			"clients": []ClientSpec{spec},
		})
		if err != nil {
			return err
		}
		v2Payload := map[string]any{
			"id":       inboundID,
			"settings": string(settingsBytes),
		}
		_, err = c.doRequest(ctx, http.MethodPost, "/panel/api/inbounds/updateClient/"+url.PathEscape(clientKey), v2Payload)
		return err
	}, verify)
}

func (c *Client) DeleteClient(ctx context.Context, inboundID int64, clientKey string) error {
	verify := func() (bool, error) {
		inb, err := c.GetInbound(ctx, inboundID)
		if err != nil {
			return false, err
		}
		return !inboundContainsClient(inb, clientKey, clientKey, clientKey), nil
	}

	return c.retryWriteWithVerification(ctx, func() error {
		if !c.preferV2Legacy() {
			_, err := c.doRequest(ctx, http.MethodPost, "/panel/api/clients/delete/"+url.PathEscape(clientKey), nil)
			if err == nil {
				c.setDetectedGeneration(GenV3Modern)
				return nil
			}
			if !errors.Is(err, ErrNotFound) || c.cfg.APIGeneration == GenV3Modern {
				return err
			}
			c.setDetectedGeneration(GenV2Legacy)
		}

		endpoint := fmt.Sprintf("/panel/api/inbounds/%d/delClient/%s", inboundID, url.PathEscape(clientKey))
		_, err := c.doRequest(ctx, http.MethodPost, endpoint, nil)
		return err
	}, verify)
}

func (c *Client) ResetClientTraffic(ctx context.Context, inboundID int64, email string) error {
	if !c.preferV2Legacy() {
		_, err := c.doRequest(ctx, http.MethodPost, "/panel/api/clients/resetTraffic/"+url.PathEscape(email), nil)
		if err == nil {
			c.setDetectedGeneration(GenV3Modern)
			return nil
		}
		if !errors.Is(err, ErrNotFound) || c.cfg.APIGeneration == GenV3Modern {
			return err
		}
		c.setDetectedGeneration(GenV2Legacy)
	}

	endpoint := fmt.Sprintf("/panel/api/inbounds/%d/resetClientTraffic/%s", inboundID, url.PathEscape(email))
	_, err := c.doRequest(ctx, http.MethodPost, endpoint, nil)
	return err
}

func (c *Client) GetClientShareLinks(ctx context.Context, email string, inboundHint *Inbound) ([]string, error) {
	effectiveHost := strings.TrimSpace(c.cfg.PublicHost)
	if effectiveHost == "" {
		effectiveHost = c.baseHost
	}

	if !c.preferV2Legacy() {
		raw, err := c.doRequest(ctx, http.MethodGet, "/panel/api/clients/links/"+url.PathEscape(email), nil)
		if err == nil {
			c.setDetectedGeneration(GenV3Modern)
			links := parseShareLinksObj(raw)
			if len(links) > 0 {
				return RewriteShareLinks(links, c.cfg.PublicHost, c.baseHost), nil
			}
		} else if errors.Is(err, ErrNotFound) {
			c.setDetectedGeneration(GenV2Legacy)
		}
	}

	var inbounds []Inbound
	if inboundHint != nil {
		inbounds = []Inbound{*inboundHint}
	} else {
		list, err := c.ListInbounds(ctx)
		if err != nil {
			return nil, err
		}
		inbounds = list
	}

	links := make([]string, 0)
	for _, inb := range inbounds {
		built := BuildDeterministicLinks(inb, email, effectiveHost)
		links = append(links, built...)
	}
	return RewriteShareLinks(links, c.cfg.PublicHost, c.baseHost), nil
}

func parseShareLinksObj(raw json.RawMessage) []string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil
	}
	var strList []string
	if json.Unmarshal(trimmed, &strList) == nil && len(strList) > 0 {
		return strList
	}
	var objList []struct {
		Link string `json:"link"`
		URI  string `json:"uri"`
	}
	if json.Unmarshal(trimmed, &objList) == nil && len(objList) > 0 {
		out := make([]string, 0, len(objList))
		for _, item := range objList {
			if item.Link != "" {
				out = append(out, item.Link)
			} else if item.URI != "" {
				out = append(out, item.URI)
			}
		}
		return out
	}
	var single struct {
		Links []string `json:"links"`
	}
	if json.Unmarshal(trimmed, &single) == nil && len(single.Links) > 0 {
		return single.Links
	}
	return nil
}

func ParseInboundClients(settingsJSON string) []ClientSpec {
	if strings.TrimSpace(settingsJSON) == "" {
		return nil
	}
	var parsed struct {
		Clients []ClientSpec `json:"clients"`
	}
	if err := json.Unmarshal([]byte(settingsJSON), &parsed); err != nil {
		return nil
	}
	return parsed.Clients
}

func inboundContainsClient(inb *Inbound, email string, id string, password string) bool {
	if inb == nil {
		return false
	}
	for _, cl := range ParseInboundClients(inb.Settings) {
		if email != "" && strings.EqualFold(cl.Email, email) {
			return true
		}
		if id != "" && (cl.ID == id || cl.UUID == id) {
			return true
		}
		if password != "" && cl.Password == password {
			return true
		}
	}
	for _, st := range inb.ClientStats {
		if email != "" && strings.EqualFold(st.Email, email) {
			return true
		}
	}
	return false
}

func ClientKeyForSpec(protocol string, spec ClientSpec) string {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "trojan", "shadowsocks":
		if spec.Password != "" {
			return spec.Password
		}
	}
	if spec.ID != "" {
		return spec.ID
	}
	if spec.UUID != "" {
		return spec.UUID
	}
	if spec.Password != "" {
		return spec.Password
	}
	return spec.Email
}

func ParseInboundID(raw string) (int64, error) {
	return strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
}
