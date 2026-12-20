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
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/9seconds/mtg/v2/antireplay"
	"github.com/9seconds/mtg/v2/essentials"
	"github.com/9seconds/mtg/v2/ipblocklist"
	"github.com/9seconds/mtg/v2/logger"
	"github.com/9seconds/mtg/v2/mtglib"
	"github.com/9seconds/mtg/v2/network"

	"mixgate/internal/agenthub"
)

type InboundSettings struct {
	BareSecret    string `json:"bare_secret"`
	FakeTLSDomain string `json:"fake_tls_domain"`
	DecoyDomain   string `json:"decoy_domain,omitempty"`
	Secret        string `json:"secret"`
	AdTag         string `json:"ad_tag,omitempty"`
	ListenIP      string `json:"listen_ip,omitempty"`
	PublicIPv4    string `json:"public_ipv4,omitempty"`
	PublicIPv6    string `json:"public_ipv6,omitempty"`
	Concurrency   uint   `json:"concurrency,omitempty"`
	PreferIP      string `json:"prefer_ip,omitempty"`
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
		d = "cloudflare.com"
	}
	full := "ee" + bare + hex.EncodeToString([]byte(d))
	if _, err := mtglib.ParseSecret(full); err != nil {
		return "", fmt.Errorf("invalid mtg secret: %w", err)
	}
	return full, nil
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
	if _, err := mtglib.ParseSecret(s); err != nil {
		return fmt.Errorf("mtglib secret validation failed: %w", err)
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

func BuildTelegramLinks(serverHost string, port int, secret string) (tgURI string, tmeURL string) {
	q := fmt.Sprintf("server=%s&port=%d&secret=%s", url.QueryEscape(serverHost), port, url.QueryEscape(secret))
	return "tg://proxy?" + q, "https://t.me/proxy?" + q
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

type countingConn struct {
	essentials.Conn
	rxBytes *atomic.Int64
	txBytes *atomic.Int64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.rxBytes != nil {
		c.rxBytes.Add(int64(n))
	}
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && c.txBytes != nil {
		c.txBytes.Add(int64(n))
	}
	return n, err
}

func WrapCountingConn(conn net.Conn, rxBytes, txBytes *atomic.Int64) essentials.Conn {
	return &countingConn{
		Conn:    essentials.WrapNetConn(conn),
		rxBytes: rxBytes,
		txBytes: txBytes,
	}
}

type countingNetwork struct {
	base    mtglib.Network
	rxBytes *atomic.Int64
	txBytes *atomic.Int64
}

func (n *countingNetwork) Dial(networkName, address string) (essentials.Conn, error) {
	conn, err := n.base.Dial(networkName, address)
	if err != nil {
		return nil, err
	}
	return &countingConn{Conn: conn, rxBytes: n.rxBytes, txBytes: n.txBytes}, nil
}

func (n *countingNetwork) DialContext(ctx context.Context, networkName, address string) (essentials.Conn, error) {
	conn, err := n.base.DialContext(ctx, networkName, address)
	if err != nil {
		return nil, err
	}
	return &countingConn{Conn: conn, rxBytes: n.rxBytes, txBytes: n.txBytes}, nil
}

func (n *countingNetwork) MakeHTTPClient(dialFunc func(ctx context.Context, network, address string) (essentials.Conn, error)) *http.Client {
	return n.base.MakeHTTPClient(dialFunc)
}

func (n *countingNetwork) NativeDialer() *net.Dialer {
	return n.base.NativeDialer()
}

type metricsEventStream struct {
	activeConns *atomic.Int64
}

func (m *metricsEventStream) Send(ctx context.Context, evt mtglib.Event) {
	if m.activeConns == nil {
		return
	}
	switch evt.(type) {
	case mtglib.EventStart:
		m.activeConns.Add(1)
	case mtglib.EventFinish:
		if m.activeConns.Add(-1) < 0 {
			m.activeConns.Store(0)
		}
	}
}

type readyListener struct {
	net.Listener
	once  sync.Once
	ready chan struct{}
}

func (rl *readyListener) Accept() (net.Conn, error) {
	rl.once.Do(func() {
		close(rl.ready)
	})
	return rl.Listener.Accept()
}

type listenerInstance struct {
	mu           sync.Mutex
	inboundID    int64
	port         int
	secret       string
	decoyDomain  string
	adTag        string
	concurrency  uint
	preferIP     string
	publicIPv4   string
	publicIPv6   string
	clientIDs    []int64
	ln           net.Listener
	proxy        *mtglib.Proxy
	ready        chan struct{}
	done         chan struct{}
	stopped      bool
	activeConns  atomic.Int64
	rxBytes      atomic.Int64
	txBytes      atomic.Int64
	rxBytesDelta atomic.Int64
	txBytesDelta atomic.Int64
}

func (li *listenerInstance) stop() {
	li.mu.Lock()
	if li.stopped {
		li.mu.Unlock()
		return
	}
	li.stopped = true
	ln := li.ln
	proxy := li.proxy
	ready := li.ready
	done := li.done
	li.ln = nil
	li.proxy = nil
	li.mu.Unlock()

	if ready != nil && done != nil {
		select {
		case <-ready:
		case <-done:
		}
	}
	if ln != nil {
		_ = ln.Close()
	}
	if proxy != nil {
		proxy.Shutdown()
	}
	if done != nil {
		<-done
	}
}

type countingDualConn struct {
	essentials.Conn
	totalRx *atomic.Int64
	totalTx *atomic.Int64
	deltaRx *atomic.Int64
	deltaTx *atomic.Int64
}

func (c *countingDualConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		v := int64(n)
		c.totalRx.Add(v)
		c.deltaRx.Add(v)
	}
	return n, err
}

func (c *countingDualConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		v := int64(n)
		c.totalTx.Add(v)
		c.deltaTx.Add(v)
	}
	return n, err
}

type dualCountingNetwork struct {
	base    mtglib.Network
	totalRx *atomic.Int64
	totalTx *atomic.Int64
	deltaRx *atomic.Int64
	deltaTx *atomic.Int64
}

func (n *dualCountingNetwork) Dial(networkName, address string) (essentials.Conn, error) {
	conn, err := n.base.Dial(networkName, address)
	if err != nil {
		return nil, err
	}
	return &countingDualConn{
		Conn:    conn,
		totalRx: n.totalRx,
		totalTx: n.totalTx,
		deltaRx: n.deltaRx,
		deltaTx: n.deltaTx,
	}, nil
}

func (n *dualCountingNetwork) DialContext(ctx context.Context, networkName, address string) (essentials.Conn, error) {
	conn, err := n.base.DialContext(ctx, networkName, address)
	if err != nil {
		return nil, err
	}
	return &countingDualConn{
		Conn:    conn,
		totalRx: n.totalRx,
		totalTx: n.totalTx,
		deltaRx: n.deltaRx,
		deltaTx: n.deltaTx,
	}, nil
}

func (n *dualCountingNetwork) MakeHTTPClient(dialFunc func(ctx context.Context, network, address string) (essentials.Conn, error)) *http.Client {
	return n.base.MakeHTTPClient(dialFunc)
}

func (n *dualCountingNetwork) NativeDialer() *net.Dialer {
	return n.base.NativeDialer()
}

type countingDialer struct {
	base    network.Dialer
	totalRx *atomic.Int64
	totalTx *atomic.Int64
	deltaRx *atomic.Int64
	deltaTx *atomic.Int64
}

func (d *countingDialer) Dial(networkName, address string) (essentials.Conn, error) {
	conn, err := d.base.Dial(networkName, address)
	if err != nil {
		return nil, err
	}
	return &countingDualConn{
		Conn:    conn,
		totalRx: d.totalRx,
		totalTx: d.totalTx,
		deltaRx: d.deltaRx,
		deltaTx: d.deltaTx,
	}, nil
}

func (d *countingDialer) DialContext(ctx context.Context, networkName, address string) (essentials.Conn, error) {
	conn, err := d.base.DialContext(ctx, networkName, address)
	if err != nil {
		return nil, err
	}
	return &countingDualConn{
		Conn:    conn,
		totalRx: d.totalRx,
		totalTx: d.totalTx,
		deltaRx: d.deltaRx,
		deltaTx: d.deltaTx,
	}, nil
}

type Manager struct {
	mu          sync.Mutex
	errMu       sync.Mutex
	instances   map[int64]*listenerInstance
	proxyConfig string
	lastErr     string
}

func NewManager() *Manager {
	return &Manager{
		instances: make(map[int64]*listenerInstance),
	}
}

func normalizePreferIP(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "prefer-ipv4", "prefer-ipv6", "only-ipv4", "only-ipv6":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "prefer-ipv4"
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
		preferIP := normalizePreferIP(settings.PreferIP)
		concurrency := settings.Concurrency
		if concurrency == 0 {
			concurrency = 8192
		}
		if inst.port != inb.ListenPort || inst.secret != secret || inst.decoyDomain != decoy ||
			inst.adTag != settings.AdTag || inst.preferIP != preferIP || inst.concurrency != concurrency {
			inst.stop()
			delete(m.instances, id)
		} else {
			inst.clientIDs = extractEnabledClientIDs(inb.Clients)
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
		secretStr := resolveFullSecret(settings)
		if err := ValidateFakeTLSSecret(secretStr); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		parsedSecret, err := mtglib.ParseSecret(secretStr)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}

		baseDialer, err := network.NewDefaultDialer(10*time.Second, 16384)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("init mtg dialer: %w", err)
			}
			continue
		}

		concurrency := settings.Concurrency
		if concurrency == 0 {
			concurrency = 8192
		}
		preferIP := normalizePreferIP(settings.PreferIP)

		inst := &listenerInstance{
			inboundID:   id,
			port:        inb.ListenPort,
			secret:      secretStr,
			decoyDomain: resolveDecoyDomain(settings),
			adTag:       settings.AdTag,
			concurrency: concurrency,
			preferIP:    preferIP,
			publicIPv4:  settings.PublicIPv4,
			publicIPv6:  settings.PublicIPv6,
			clientIDs:   extractEnabledClientIDs(inb.Clients),
		}

		wrappedDialer := &countingDialer{
			base:    baseDialer,
			totalRx: &inst.rxBytes,
			totalTx: &inst.txBytes,
			deltaRx: &inst.rxBytesDelta,
			deltaTx: &inst.txBytesDelta,
		}
		mtgNet, err := network.NewNetwork(wrappedDialer, "MixGate-MTG", "1.1.1.1", 10*time.Second)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("init mtg network: %w", err)
			}
			continue
		}

		proxy, err := mtglib.NewProxy(mtglib.ProxyOpts{
			Secret:                   parsedSecret,
			Network:                  mtgNet,
			AntiReplayCache:          antireplay.NewNoop(),
			IPBlocklist:              ipblocklist.NewNoop(),
			IPAllowlist:              ipblocklist.NewNoop(),
			EventStream:              &metricsEventStream{activeConns: &inst.activeConns},
			Logger:                   logger.NewNoopLogger(),
			PreferIP:                 preferIP,
			DomainFrontingPort:       443,
			TolerateTimeSkewness:     5 * time.Second,
			Concurrency:              concurrency,
			BufferSize:               16384,
			AllowFallbackOnUnknownDC: true,
		})
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("init mtg proxy: %w", err)
			}
			continue
		}

		listenIP := strings.TrimSpace(settings.ListenIP)
		if listenIP == "" {
			listenIP = "0.0.0.0"
		}
		ln, err := net.Listen("tcp", net.JoinHostPort(listenIP, fmt.Sprintf("%d", inb.ListenPort)))
		if err != nil {
			proxy.Shutdown()
			if firstErr == nil {
				firstErr = fmt.Errorf("listen mtproto %s:%d: %w", listenIP, inb.ListenPort, err)
			}
			continue
		}

		ready := make(chan struct{})
		done := make(chan struct{})
		wrappedLn := &readyListener{Listener: ln, ready: ready}

		inst.ln = ln
		inst.proxy = proxy
		inst.ready = ready
		inst.done = done
		m.instances[id] = inst
		go func(p *mtglib.Proxy, l net.Listener, ch chan struct{}, inboundID int64) {
			defer close(ch)
			defer func() {
				if rec := recover(); rec != nil {
					m.errMu.Lock()
					m.lastErr = fmt.Sprintf("mtproto inbound %d panic recovered: %v", inboundID, rec)
					m.errMu.Unlock()
				}
			}()
			if sErr := p.Serve(l); sErr != nil {
				m.errMu.Lock()
				m.lastErr = sErr.Error()
				m.errMu.Unlock()
			}
		}(proxy, wrappedLn, done, id)
	}

	m.errMu.Lock()
	if firstErr != nil {
		m.lastErr = firstErr.Error()
	} else {
		m.lastErr = ""
	}
	m.errMu.Unlock()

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

func extractEnabledClientIDs(clients []agenthub.SyncClient) []int64 {
	out := make([]int64, 0, len(clients))
	for _, c := range clients {
		if c.Enabled && c.ClientID > 0 {
			out = append(out, c.ClientID)
		}
	}
	return out
}

func resolveDecoyDomain(s InboundSettings) string {
	if strings.TrimSpace(s.FakeTLSDomain) != "" {
		return strings.TrimSpace(s.FakeTLSDomain)
	}
	if strings.TrimSpace(s.DecoyDomain) != "" {
		return strings.TrimSpace(s.DecoyDomain)
	}
	return "cloudflare.com"
}

func resolveFullSecret(s InboundSettings) string {
	if strings.TrimSpace(s.Secret) != "" {
		return strings.ToLower(strings.TrimSpace(s.Secret))
	}
	if s.BareSecret != "" {
		if full, err := BuildFakeTLSSecret(s.BareSecret, resolveDecoyDomain(s)); err == nil {
			return full
		}
	}
	return ""
}

func (m *Manager) IsRunning() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.instances) > 0
}

func (m *Manager) LastError() string {
	m.errMu.Lock()
	defer m.errMu.Unlock()
	return m.lastErr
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

func (m *Manager) CollectStats() []agenthub.PeerTrafficStat {
	m.mu.Lock()
	defer m.mu.Unlock()
	stats := make([]agenthub.PeerTrafficStat, 0)
	for _, inst := range m.instances {
		dRx := inst.rxBytesDelta.Swap(0)
		dTx := inst.txBytesDelta.Swap(0)
		active := inst.activeConns.Load() > 0
		if dRx == 0 && dTx == 0 && !active {
			continue
		}
		if len(inst.clientIDs) == 0 {
			continue
		}
		targetClientID := inst.clientIDs[0]
		stats = append(stats, agenthub.PeerTrafficStat{
			ClientID:   targetClientID,
			InboundID:  inst.inboundID,
			Identifier: inst.secret,
			RxBytes:    dRx,
			TxBytes:    dTx,
			IsDelta:    true,
			Online:     active || dRx > 0 || dTx > 0,
		})
	}
	return stats
}

func (m *Manager) StopAll() {
	m.mu.Lock()
	list := make([]*listenerInstance, 0, len(m.instances))
	for id, inst := range m.instances {
		list = append(list, inst)
		delete(m.instances, id)
	}
	m.mu.Unlock()
	for _, inst := range list {
		inst.stop()
	}
}
