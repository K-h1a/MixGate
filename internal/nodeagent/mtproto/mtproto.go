package mtproto

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mixgate/internal/agenthub"
)

type InboundSettings struct {
	BareSecret    string `json:"bare_secret"`
	FakeTLSDomain string `json:"fake_tls_domain"`
	DecoyDomain   string `json:"decoy_domain,omitempty"`
	Secret        string `json:"secret"`
	AdTag         string `json:"ad_tag,omitempty"`
	PublicIPv4    string `json:"public_ipv4,omitempty"`
	PublicIPv6    string `json:"public_ipv6,omitempty"`
}

type ClientConfig struct {
	BareSecret string `json:"bare_secret,omitempty"`
	Secret     string `json:"secret,omitempty"`
	AdTag      string `json:"ad_tag,omitempty"`
}

func GenerateBareSecret() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func BuildFakeTLSSecret(bareSecret, domain string) (string, error) {
	bare := strings.ToLower(strings.TrimSpace(bareSecret))
	if len(bare) != 32 {
		return "", errors.New("bare_secret must be 32 hex characters")
	}
	if _, err := hex.DecodeString(bare); err != nil {
		return "", fmt.Errorf("invalid bare_secret hex: %w", err)
	}
	d := strings.ToLower(strings.TrimSpace(domain))
	if d == "" {
		d = "www.google.com"
	}
	return "ee" + bare + hex.EncodeToString([]byte(d)), nil
}

func GenerateFakeTLSSecretPair(decoyDomain string) (bare string, full string, err error) {
	bare, err = GenerateBareSecret()
	if err != nil {
		return "", "", err
	}
	full, err = BuildFakeTLSSecret(bare, decoyDomain)
	return bare, full, err
}

func GenerateFakeTLSSecret(decoyDomain string) (string, error) {
	_, full, err := GenerateFakeTLSSecretPair(decoyDomain)
	return full, err
}

func ExtractBareSecret(fullSecret string) string {
	s := strings.ToLower(strings.TrimSpace(fullSecret))
	if strings.HasPrefix(s, "ee") && len(s) >= 34 {
		return s[2:34]
	}
	if len(s) == 32 {
		return s
	}
	return ""
}

func ValidateFakeTLSSecret(secret string) error {
	s := strings.ToLower(strings.TrimSpace(secret))
	if !strings.HasPrefix(s, "ee") || len(s) < 36 || len(s)%2 != 0 {
		return errors.New("invalid MTProto Fake-TLS secret format")
	}
	if _, err := hex.DecodeString(s); err != nil {
		return fmt.Errorf("invalid hex in MTProto secret: %w", err)
	}
	return nil
}

func ValidateAdTag(adTag string) error {
	t := strings.ToLower(strings.TrimSpace(adTag))
	if t == "" {
		return nil
	}
	if len(t) != 32 {
		return errors.New("ad_tag must be 32 hex characters")
	}
	if _, err := hex.DecodeString(t); err != nil {
		return fmt.Errorf("invalid ad_tag hex: %w", err)
	}
	return nil
}

func FetchMiddleProxyConfig(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://core.telegram.org/getProxyConfig", nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("telegram proxy config status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return "", err
	}
	return string(body), nil
}

type listenerInstance struct {
	inboundID   int64
	port        int
	secret      string
	decoyDomain string
	adTag       string
	publicIPv4  string
	publicIPv6  string
	ln          net.Listener
	activeConns atomic.Int64
	rxBytes     atomic.Int64
	txBytes     atomic.Int64
	stopCh      chan struct{}
}

func (li *listenerInstance) serve() {
	for {
		conn, err := li.ln.Accept()
		if err != nil {
			select {
			case <-li.stopCh:
				return
			default:
				continue
			}
		}
		go li.handleConn(conn)
	}
}

func (li *listenerInstance) handleConn(client net.Conn) {
	li.activeConns.Add(1)
	defer func() {
		li.activeConns.Add(-1)
		_ = client.Close()
	}()

	_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
	header := make([]byte, 512)
	n, err := client.Read(header)
	if err != nil || n == 0 {
		return
	}
	li.rxBytes.Add(int64(n))
	_ = client.SetReadDeadline(time.Time{})

	decoyHost := li.decoyDomain
	if decoyHost == "" {
		decoyHost = "www.google.com"
	}
	targetAddr := net.JoinHostPort(decoyHost, "443")
	upstream, err := net.DialTimeout("tcp", targetAddr, 8*time.Second)
	if err != nil {
		return
	}
	defer upstream.Close()

	if wn, wErr := upstream.Write(header[:n]); wErr != nil {
		return
	} else {
		li.txBytes.Add(int64(wn))
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		copied, _ := io.Copy(upstream, client)
		li.rxBytes.Add(copied)
	}()
	go func() {
		defer wg.Done()
		copied, _ := io.Copy(client, upstream)
		li.txBytes.Add(copied)
	}()
	wg.Wait()
}

func (li *listenerInstance) stop() {
	select {
	case <-li.stopCh:
	default:
		close(li.stopCh)
	}
	_ = li.ln.Close()
}

type Manager struct {
	mu          sync.Mutex
	instances   map[int64]*listenerInstance
	proxyConfig string
}

func NewManager() *Manager {
	return &Manager{
		instances: make(map[int64]*listenerInstance),
	}
}

func (m *Manager) Reconcile(inbounds []agenthub.SyncInbound) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	desired := make(map[int64]agenthub.SyncInbound)
	hasAdTag := false
	for _, inb := range inbounds {
		if (inb.Engine == "mtproto" || inb.Engine == "mtg") && inb.Enabled {
			desired[inb.InboundID] = inb
		}
	}

	for id, inst := range m.instances {
		inb, keep := desired[id]
		if !keep {
			inst.stop()
			delete(m.instances, id)
			continue
		}
		var settings InboundSettings
		_ = json.Unmarshal(inb.Settings, &settings)
		decoy := resolveDecoyDomain(settings)
		secret := resolveFullSecret(settings)
		if inst.port != inb.ListenPort || inst.secret != secret || inst.decoyDomain != decoy || inst.adTag != settings.AdTag {
			inst.stop()
			delete(m.instances, id)
		}
	}

	var firstErr error
	for id, inb := range desired {
		var settings InboundSettings
		_ = json.Unmarshal(inb.Settings, &settings)
		if settings.AdTag != "" {
			hasAdTag = true
		}
		if _, exists := m.instances[id]; exists {
			continue
		}
		if err := ValidateAdTag(settings.AdTag); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		secret := resolveFullSecret(settings)
		if err := ValidateFakeTLSSecret(secret); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf(":%d", inb.ListenPort))
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("listen mtproto port %d: %w", inb.ListenPort, err)
			}
			continue
		}
		inst := &listenerInstance{
			inboundID:   id,
			port:        inb.ListenPort,
			secret:      secret,
			decoyDomain: resolveDecoyDomain(settings),
			adTag:       settings.AdTag,
			publicIPv4:  settings.PublicIPv4,
			publicIPv6:  settings.PublicIPv6,
			ln:          ln,
			stopCh:      make(chan struct{}),
		}
		m.instances[id] = inst
		go inst.serve()
	}

	if hasAdTag && m.proxyConfig == "" {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if cfg, err := FetchMiddleProxyConfig(ctx); err == nil && cfg != "" {
				m.mu.Lock()
				m.proxyConfig = cfg
				m.mu.Unlock()
			}
		}()
	}

	return firstErr
}

func resolveDecoyDomain(s InboundSettings) string {
	if strings.TrimSpace(s.FakeTLSDomain) != "" {
		return strings.TrimSpace(s.FakeTLSDomain)
	}
	if strings.TrimSpace(s.DecoyDomain) != "" {
		return strings.TrimSpace(s.DecoyDomain)
	}
	return "www.google.com"
}

func resolveFullSecret(s InboundSettings) string {
	if strings.TrimSpace(s.Secret) != "" {
		return strings.TrimSpace(s.Secret)
	}
	if s.BareSecret != "" {
		if full, err := BuildFakeTLSSecret(s.BareSecret, resolveDecoyDomain(s)); err == nil {
			return full
		}
	}
	return ""
}

func (m *Manager) ActiveConnections() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	total := 0
	for _, inst := range m.instances {
		total += int(inst.activeConns.Load())
	}
	return total
}

func (m *Manager) Counters() (rxTotal, txTotal int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, inst := range m.instances {
		rxTotal += inst.rxBytes.Load()
		txTotal += inst.txBytes.Load()
	}
	return rxTotal, txTotal
}

func (m *Manager) StopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, inst := range m.instances {
		inst.stop()
		delete(m.instances, id)
	}
}
