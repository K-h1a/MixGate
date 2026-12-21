package wg

import (
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"time"

	"mixgate/internal/agenthub"
)

type AmneziaParams struct {
	Jc   int `json:"jc,omitempty"`
	Jmin int `json:"jmin,omitempty"`
	Jmax int `json:"jmax,omitempty"`
	S1   int `json:"s1,omitempty"`
	S2   int `json:"s2,omitempty"`
	H1   int `json:"h1,omitempty"`
	H2   int `json:"h2,omitempty"`
	H3   int `json:"h3,omitempty"`
	H4   int `json:"h4,omitempty"`
}

func ValidateAmneziaParams(p *AmneziaParams) error {
	if p == nil {
		return fmt.Errorf("amneziawg obfuscation parameters are required")
	}
	if p.Jc < 1 || p.Jc > 128 {
		return fmt.Errorf("amneziawg jc must be between 1 and 128")
	}
	if p.Jmin < 0 || p.Jmin >= p.Jmax || p.Jmax > 1280 {
		return fmt.Errorf("amneziawg jmin must be less than jmax and jmax must be at most 1280")
	}
	if p.S1 < 0 || p.S2 < 0 || p.S1 > 1132 || p.S2 > 1188 {
		return fmt.Errorf("amneziawg s1/s2 padding values are out of range")
	}
	if p.S1+56 == p.S2 {
		return fmt.Errorf("amneziawg constraint violated: S1 + 56 must not equal S2")
	}
	headers := [4]int{p.H1, p.H2, p.H3, p.H4}
	seen := make(map[int]struct{}, 4)
	for _, h := range headers {
		if h < 5 || h > 2147483647 {
			return fmt.Errorf("amneziawg header IDs H1-H4 must be between 5 and 2147483647")
		}
		if _, dup := seen[h]; dup {
			return fmt.Errorf("amneziawg header IDs H1, H2, H3, and H4 must be strictly distinct")
		}
		seen[h] = struct{}{}
	}
	return nil
}

type InboundSettings struct {
	InterfaceName string         `json:"interface_name"`
	PrivateKey    string         `json:"private_key"`
	PublicKey     string         `json:"public_key"`
	AddressCIDR   string         `json:"address_cidr"`
	MTU           int            `json:"mtu"`
	DNS           string         `json:"dns"`
	Amnezia       *AmneziaParams `json:"amnezia,omitempty"`
}

type PeerKeypair struct {
	DeviceName   string `json:"device_name"`
	PrivateKey   string `json:"private_key"`
	PublicKey    string `json:"public_key"`
	PresharedKey string `json:"preshared_key,omitempty"`
	AssignedIP   string `json:"assigned_ip"`
}

type ClientConfig struct {
	PublicKey    string        `json:"public_key,omitempty"`
	PrivateKey   string        `json:"private_key,omitempty"`
	PresharedKey string        `json:"preshared_key,omitempty"`
	AssignedIP   string        `json:"assigned_ip,omitempty"`
	Peers        []PeerKeypair `json:"peers,omitempty"`
}

type PeerSpec struct {
	ClientID     int64
	InboundID    int64
	PublicKey    string
	PresharedKey string
	AllowedIPs   []string
}

type InterfaceSpec struct {
	InboundID     int64
	InterfaceName string
	PrivateKey    string
	AddressCIDR   string
	ListenPort    int
	MTU           int
	Amnezia       *AmneziaParams
	Peers         []PeerSpec
}

type PeerObservation struct {
	PublicKey     string
	RxBytes       int64
	TxBytes       int64
	LastHandshake time.Time
	EndpointIP    string
}

type Driver interface {
	ReconcileInterface(spec InterfaceSpec) error
	RemoveInterface(name string) error
	ListPeers(ifaceName string) ([]PeerObservation, error)
}

type ipObservation struct {
	ip   string
	seen time.Time
}

type FlappingDetector struct {
	mu          sync.Mutex
	window      time.Duration
	threshold   int
	history     map[string][]ipObservation
	lastAlerted map[string]time.Time
}

func NewFlappingDetector(window time.Duration, threshold int) *FlappingDetector {
	if window <= 0 {
		window = 60 * time.Second
	}
	if threshold <= 1 {
		threshold = 3
	}
	return &FlappingDetector{
		window:      window,
		threshold:   threshold,
		history:     make(map[string][]ipObservation),
		lastAlerted: make(map[string]time.Time),
	}
}

func (d *FlappingDetector) Observe(publicKey, endpointIP string, now time.Time) ([]string, bool) {
	if publicKey == "" || endpointIP == "" {
		return nil, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	cutoff := now.Add(-d.window)
	entries := d.history[publicKey]
	pruned := make([]ipObservation, 0, len(entries)+1)
	for _, e := range entries {
		if !e.seen.Before(cutoff) {
			pruned = append(pruned, e)
		}
	}
	if len(pruned) == 0 || pruned[len(pruned)-1].ip != endpointIP {
		pruned = append(pruned, ipObservation{ip: endpointIP, seen: now})
	}
	d.history[publicKey] = pruned

	distinct := make([]string, 0)
	seenSet := make(map[string]struct{})
	for _, e := range pruned {
		if _, ok := seenSet[e.ip]; !ok {
			seenSet[e.ip] = struct{}{}
			distinct = append(distinct, e.ip)
		}
	}

	if len(distinct) > d.threshold {
		if last, ok := d.lastAlerted[publicKey]; !ok || now.Sub(last) >= d.window {
			d.lastAlerted[publicKey] = now
			return distinct, true
		}
	}
	return distinct, false
}

type EngineStatus struct {
	Running    bool
	Interfaces int
	Peers      int
	LastError  string
}

type peerCounter struct {
	RxBytes int64
	TxBytes int64
}

type Manager struct {
	driver    Driver
	pbrDriver PBRDriver
	detector  *FlappingDetector

	mu           sync.Mutex
	active       map[string]InterfaceSpec
	activePBR    map[int64]PBRBridgeSpec
	peerLookup   map[string]PeerSpec
	lastCounters map[string]peerCounter
	lastError    string
}

func NewManager(driver Driver) *Manager {
	if driver == nil {
		driver = NewDefaultDriver()
	}
	return &Manager{
		driver:       driver,
		pbrDriver:    NewDefaultPBRDriver(),
		detector:     NewFlappingDetector(60*time.Second, 3),
		active:       make(map[string]InterfaceSpec),
		activePBR:    make(map[int64]PBRBridgeSpec),
		peerLookup:   make(map[string]PeerSpec),
		lastCounters: make(map[string]peerCounter),
	}
}

func (m *Manager) Reconcile(inbounds []agenthub.SyncInbound) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	desired := make(map[string]InterfaceSpec)
	newLookup := make(map[string]PeerSpec)

	for _, inb := range inbounds {
		if inb.Engine != "kernel_wg" || !inb.Enabled {
			continue
		}
		var settings InboundSettings
		if err := json.Unmarshal(inb.Settings, &settings); err != nil {
			return fmt.Errorf("parse wg inbound %s settings: %w", inb.Tag, err)
		}
		ifaceName := settings.InterfaceName
		if ifaceName == "" {
			ifaceName = fmt.Sprintf("wg%d", inb.InboundID)
		}
		mtu := settings.MTU
		if mtu <= 0 {
			mtu = 1420
		}
		addrCIDR := settings.AddressCIDR
		if addrCIDR == "" {
			var legacy struct {
				SubnetCIDR string `json:"subnet_cidr"`
			}
			if _ = json.Unmarshal(inb.Settings, &legacy); legacy.SubnetCIDR != "" {
				addrCIDR = legacy.SubnetCIDR
			}
		}
		if addrCIDR == "" {
			addrCIDR = "10.66.66.1/24"
		}

		peers := make([]PeerSpec, 0, len(inb.Clients))
		for _, cl := range inb.Clients {
			if !cl.Enabled {
				continue
			}
			var cc ClientConfig
			if err := json.Unmarshal(cl.Config, &cc); err != nil {
				continue
			}
			var pubKey, psk, assignedIP string
			if cc.PublicKey != "" && cc.AssignedIP != "" {
				pubKey = cc.PublicKey
				psk = cc.PresharedKey
				assignedIP = cc.AssignedIP
			} else if len(cc.Peers) > 0 && cc.Peers[0].PublicKey != "" && cc.Peers[0].AssignedIP != "" {
				pubKey = cc.Peers[0].PublicKey
				psk = cc.Peers[0].PresharedKey
				assignedIP = cc.Peers[0].AssignedIP
			}
			if pubKey != "" && assignedIP != "" {
				ps := PeerSpec{
					ClientID:     cl.ClientID,
					InboundID:    inb.InboundID,
					PublicKey:    pubKey,
					PresharedKey: psk,
					AllowedIPs:   []string{ensureHostCIDR(assignedIP)},
				}
				peers = append(peers, ps)
				newLookup[pubKey] = ps
			}
		}

		spec := InterfaceSpec{
			InboundID:     inb.InboundID,
			InterfaceName: ifaceName,
			PrivateKey:    settings.PrivateKey,
			AddressCIDR:   addrCIDR,
			ListenPort:    inb.ListenPort,
			MTU:           mtu,
			Amnezia:       settings.Amnezia,
			Peers:         peers,
		}
		desired[ifaceName] = spec
	}

	var firstErr error
	for name := range m.active {
		if _, keep := desired[name]; !keep {
			if err := m.driver.RemoveInterface(name); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}

	for _, spec := range desired {
		if err := m.driver.ReconcileInterface(spec); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	m.active = desired
	m.peerLookup = newLookup
	if firstErr != nil {
		m.lastError = firstErr.Error()
	} else {
		m.lastError = ""
	}
	return firstErr
}

func (m *Manager) Status() EngineStatus {
	m.mu.Lock()
	activeCount := len(m.active)
	peerCount := len(m.peerLookup)
	lastErr := m.lastError
	ifaces := make([]string, 0, len(m.active))
	for name := range m.active {
		ifaces = append(ifaces, name)
	}
	m.mu.Unlock()

	if activeCount == 0 {
		return EngineStatus{
			Running:    false,
			Interfaces: 0,
			Peers:      0,
			LastError:  lastErr,
		}
	}

	verifiedPeers := 0
	anyVerified := false
	for _, name := range ifaces {
		if obs, err := m.driver.ListPeers(name); err == nil {
			anyVerified = true
			verifiedPeers += len(obs)
		}
	}
	if anyVerified {
		peerCount = verifiedPeers
	}
	return EngineStatus{
		Running:    anyVerified || lastErr == "",
		Interfaces: activeCount,
		Peers:      peerCount,
		LastError:  lastErr,
	}
}

func computeCounterDelta(current, last int64) int64 {
	if current < 0 {
		return 0
	}
	if current >= last {
		return current - last
	}
	return current
}

func (m *Manager) CollectStats() ([]agenthub.PeerTrafficStat, []agenthub.FlappingEvent) {
	m.mu.Lock()
	activeCopy := make(map[string]InterfaceSpec, len(m.active))
	for k, v := range m.active {
		activeCopy[k] = v
	}
	lookupCopy := make(map[string]PeerSpec, len(m.peerLookup))
	for k, v := range m.peerLookup {
		lookupCopy[k] = v
	}
	m.mu.Unlock()

	now := time.Now().UTC()
	aggByClient := make(map[int64]*agenthub.PeerTrafficStat)
	flaps := make([]agenthub.FlappingEvent, 0)

	for ifaceName, spec := range activeCopy {
		obsList, err := m.driver.ListPeers(ifaceName)
		if err != nil {
			continue
		}
		for _, obs := range obsList {
			ps, ok := lookupCopy[obs.PublicKey]
			if !ok {
				continue
			}

			counterKey := ifaceName + "|" + obs.PublicKey
			m.mu.Lock()
			prev := m.lastCounters[counterKey]
			deltaRx := computeCounterDelta(obs.RxBytes, prev.RxBytes)
			deltaTx := computeCounterDelta(obs.TxBytes, prev.TxBytes)
			m.lastCounters[counterKey] = peerCounter{
				RxBytes: obs.RxBytes,
				TxBytes: obs.TxBytes,
			}
			m.mu.Unlock()

			online := !obs.LastHandshake.IsZero() && now.Sub(obs.LastHandshake) < 3*time.Minute
			stat, exists := aggByClient[ps.ClientID]
			if !exists {
				stat = &agenthub.PeerTrafficStat{
					ClientID:   ps.ClientID,
					InboundID:  spec.InboundID,
					Identifier: obs.PublicKey,
					EndpointIP: obs.EndpointIP,
					IsDelta:    true,
				}
				aggByClient[ps.ClientID] = stat
			}
			stat.RxBytes += deltaRx
			stat.TxBytes += deltaTx
			if obs.LastHandshake.Unix() > stat.LastHandshakeUnix {
				stat.LastHandshakeUnix = obs.LastHandshake.Unix()
			}
			if online {
				stat.Online = true
				if obs.EndpointIP != "" {
					seen := false
					for _, ip := range stat.OnlineIPs {
						if ip == obs.EndpointIP {
							seen = true
							break
						}
					}
					if !seen {
						stat.OnlineIPs = append(stat.OnlineIPs, obs.EndpointIP)
					}
				}
				if len(stat.OnlineIPs) > stat.OnlineDeviceCount {
					stat.OnlineDeviceCount = len(stat.OnlineIPs)
				}
				if stat.OnlineDeviceCount == 0 {
					stat.OnlineDeviceCount = 1
				}
			}
			if distinct, flapping := m.detector.Observe(obs.PublicKey, obs.EndpointIP, now); flapping {
				flaps = append(flaps, agenthub.FlappingEvent{
					ClientID:       ps.ClientID,
					InboundID:      spec.InboundID,
					PublicKey:      obs.PublicKey,
					DistinctIPs:    distinct,
					WindowSeconds:  60,
					DetectedAtUnix: now.Unix(),
				})
			}
		}
	}

	stats := make([]agenthub.PeerTrafficStat, 0, len(aggByClient))
	for _, s := range aggByClient {
		stats = append(stats, *s)
	}
	return stats, flaps
}

func (m *Manager) StopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pbrDriver != nil {
		for _, spec := range m.activePBR {
			_ = m.pbrDriver.RemoveBridge(spec)
		}
	}
	m.activePBR = make(map[int64]PBRBridgeSpec)
	for name := range m.active {
		_ = m.driver.RemoveInterface(name)
	}
	m.active = make(map[string]InterfaceSpec)
}

func ensureHostCIDR(ipOrCIDR string) string {
	if _, _, err := net.ParseCIDR(ipOrCIDR); err == nil {
		return ipOrCIDR
	}
	ip := net.ParseIP(ipOrCIDR)
	if ip == nil {
		return ipOrCIDR
	}
	if ip.To4() != nil {
		return ip.String() + "/32"
	}
	return ip.String() + "/128"
}
