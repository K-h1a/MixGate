package xray

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"mixgate/internal/agenthub"
	"mixgate/internal/selfupdate"
)

type EngineStatus struct {
	Running        bool
	LastError      string
	ActiveInbounds int
}

type boundedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.max <= 0 {
		b.max = 4096
	}
	if b.buf.Len()+len(p) > b.max {
		b.buf.Reset()
	}
	return b.buf.Write(p)
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(b.buf.String())
}

type clientMeta struct {
	ClientID  int64
	InboundID int64
}

type Manager struct {
	binaryPath      string
	engineAlias     string
	configPath      string
	apiPort         int
	masterBaseURL   string
	masterTLSConfig *tls.Config

	mu             sync.Mutex
	cmd            *exec.Cmd
	running        bool
	lastError      string
	activeInbounds int
	lastConfigRaw  []byte
	clientIndex    map[string]clientMeta
}

func NewManager(dataDir, binaryPath string, apiPort int) *Manager {
	if binaryPath == "" {
		binaryPath = StealthBinaryPath(DefaultStealthAlias)
	}
	if apiPort <= 0 {
		apiPort = 10085
	}
	return &Manager{
		binaryPath:  binaryPath,
		engineAlias: DefaultStealthAlias,
		configPath:  filepath.Join(dataDir, "xray.json"),
		apiPort:     apiPort,
		clientIndex: make(map[string]clientMeta),
	}
}

func EffectiveFlow(network, flow string) string {
	netType := strings.ToLower(strings.TrimSpace(network))
	if netType == "" || netType == "raw" || netType == "tcp" {
		return strings.TrimSpace(flow)
	}
	return ""
}

func BuildConfig(inbounds []agenthub.SyncInbound, apiPort int) ([]byte, map[string]clientMeta, error) {
	return BuildFullConfig(inbounds, nil, nil, apiPort)
}

func BuildFullConfig(
	inbounds []agenthub.SyncInbound,
	outbounds []agenthub.SyncOutbound,
	rules []agenthub.SyncRoutingRule,
	apiPort int,
) ([]byte, map[string]clientMeta, error) {
	return BuildFullConfigWithPolicy(inbounds, outbounds, rules, apiPort, nil)
}

func BuildFullConfigWithPolicy(
	inbounds []agenthub.SyncInbound,
	outbounds []agenthub.SyncOutbound,
	rules []agenthub.SyncRoutingRule,
	apiPort int,
	policy *agenthub.AntiBanPolicy,
) ([]byte, map[string]clientMeta, error) {
	if apiPort <= 0 {
		apiPort = 10085
	}
	xrayInbounds := make([]map[string]any, 0, len(inbounds)+1)
	xrayInbounds = append(xrayInbounds, map[string]any{
		"listen":   "127.0.0.1",
		"port":     apiPort,
		"protocol": "dokodemo-door",
		"settings": map[string]any{
			"address": "127.0.0.1",
		},
		"tag": "api",
	})

	index := make(map[string]clientMeta)

	for _, inb := range inbounds {
		if inb.Engine != "xray" || !inb.Enabled {
			continue
		}
		var settings InboundSettings
		if len(inb.Settings) > 0 {
			settings, _ = ParseInboundSettings(inb.Settings)
		}

		network := NormalizeNetwork(settings.Stream.Network)
		security := NormalizeSecurity(settings.Stream.Security)
		listenIP := strings.TrimSpace(settings.ListenIP)
		if listenIP == "" {
			listenIP = "0.0.0.0"
		}
		entry := map[string]any{
			"tag":    inb.Tag,
			"listen": listenIP,
			"port":   inb.ListenPort,
		}

		switch inb.Protocol {
		case "vless":
			entry["protocol"] = "vless"
			decryption := settings.Decryption
			if decryption == "" {
				decryption = "none"
			}
			clients := make([]map[string]any, 0, len(inb.Clients))
			for _, cl := range inb.Clients {
				if !cl.Enabled {
					continue
				}
				var cc ClientConfig
				_ = json.Unmarshal(cl.Config, &cc)
				if cc.UUID == "" {
					continue
				}
				rawFlow := cc.Flow
				if rawFlow == "" {
					rawFlow = settings.Flow
				}
				flow := EffectiveFlowWithSecurity("vless", network, security, rawFlow)
				cObj := map[string]any{
					"id":    cc.UUID,
					"email": cl.EmailOrName,
					"level": 0,
				}
				if flow != "" {
					cObj["flow"] = flow
				}
				clients = append(clients, cObj)
				index[cl.EmailOrName] = clientMeta{ClientID: cl.ClientID, InboundID: inb.InboundID}
			}
			protoSettings := map[string]any{
				"clients":    clients,
				"decryption": decryption,
			}
			if len(settings.Fallbacks) > 0 {
				protoSettings["fallbacks"] = settings.Fallbacks
			}
			entry["settings"] = protoSettings
			entry["streamSettings"] = buildStreamSettingsWithProxy(settings.Stream, inb.AcceptProxyProtocol)

		case "vmess":
			entry["protocol"] = "vmess"
			clients := make([]map[string]any, 0, len(inb.Clients))
			for _, cl := range inb.Clients {
				if !cl.Enabled {
					continue
				}
				var cc ClientConfig
				_ = json.Unmarshal(cl.Config, &cc)
				if cc.UUID == "" {
					continue
				}
				clients = append(clients, map[string]any{
					"id":      cc.UUID,
					"alterId": 0,
					"email":   cl.EmailOrName,
					"level":   0,
				})
				index[cl.EmailOrName] = clientMeta{ClientID: cl.ClientID, InboundID: inb.InboundID}
			}
			entry["settings"] = map[string]any{"clients": clients}
			entry["streamSettings"] = buildStreamSettingsWithProxy(settings.Stream, inb.AcceptProxyProtocol)

		case "trojan":
			entry["protocol"] = "trojan"
			clients := make([]map[string]any, 0, len(inb.Clients))
			for _, cl := range inb.Clients {
				if !cl.Enabled {
					continue
				}
				var cc ClientConfig
				_ = json.Unmarshal(cl.Config, &cc)
				if cc.Password == "" {
					continue
				}
				clients = append(clients, map[string]any{
					"password": cc.Password,
					"email":    cl.EmailOrName,
					"level":    0,
				})
				index[cl.EmailOrName] = clientMeta{ClientID: cl.ClientID, InboundID: inb.InboundID}
			}
			protoSettings := map[string]any{"clients": clients}
			if len(settings.Fallbacks) > 0 {
				protoSettings["fallbacks"] = settings.Fallbacks
			}
			entry["settings"] = protoSettings
			entry["streamSettings"] = buildStreamSettingsWithProxy(settings.Stream, inb.AcceptProxyProtocol)

		case "shadowsocks":
			entry["protocol"] = "shadowsocks"
			method := settings.SSMethod
			if method == "" {
				method = "2022-blake3-aes-128-gcm"
			}
			ssNet := settings.SSNetwork
			if ssNet == "" {
				ssNet = "tcp,udp"
			}
			clients := make([]map[string]any, 0, len(inb.Clients))
			for _, cl := range inb.Clients {
				if !cl.Enabled {
					continue
				}
				var cc ClientConfig
				_ = json.Unmarshal(cl.Config, &cc)
				if cc.Password == "" {
					continue
				}
				clients = append(clients, map[string]any{
					"password": cc.Password,
					"email":    cl.EmailOrName,
					"method":   method,
					"level":    0,
				})
				index[cl.EmailOrName] = clientMeta{ClientID: cl.ClientID, InboundID: inb.InboundID}
			}
			protoSettings := map[string]any{
				"method":   method,
				"network":  ssNet,
				"password": settings.SSPassword,
				"clients":  clients,
			}
			entry["settings"] = protoSettings
			entry["streamSettings"] = buildStreamSettingsWithProxy(settings.Stream, inb.AcceptProxyProtocol)

		case "hysteria2":
			entry["protocol"] = "hysteria2"
			clients := make([]map[string]any, 0, len(inb.Clients))
			for _, cl := range inb.Clients {
				if !cl.Enabled {
					continue
				}
				var cc ClientConfig
				_ = json.Unmarshal(cl.Config, &cc)
				if cc.Password == "" {
					continue
				}
				clients = append(clients, map[string]any{
					"password": cc.Password,
					"email":    cl.EmailOrName,
					"level":    0,
				})
				index[cl.EmailOrName] = clientMeta{ClientID: cl.ClientID, InboundID: inb.InboundID}
			}
			protoSettings := map[string]any{
				"clients":               clients,
				"upMbps":                settings.HysteriaUpMbps,
				"downMbps":              settings.HysteriaDownMbps,
				"ignoreClientBandwidth": settings.HysteriaIgnoreClientBW,
			}
			if settings.HysteriaObfs == "salamander" && settings.HysteriaObfsPassword != "" {
				protoSettings["obfs"] = map[string]any{
					"type":     "salamander",
					"password": settings.HysteriaObfsPassword,
				}
			}
			if settings.HysteriaPortHopping != "" {
				protoSettings["portHopping"] = settings.HysteriaPortHopping
			}
			entry["settings"] = protoSettings
			streamCopy := settings.Stream
			streamCopy.Network = "raw"
			if streamCopy.Security == "" || streamCopy.Security == "none" {
				streamCopy.Security = "tls"
			}
			entry["streamSettings"] = buildStreamSettings(streamCopy)

		case "socks5":
			entry["protocol"] = "socks"
			accounts := make([]map[string]any, 0, len(inb.Clients))
			for _, cl := range inb.Clients {
				if !cl.Enabled {
					continue
				}
				var cc ClientConfig
				_ = json.Unmarshal(cl.Config, &cc)
				if cc.Username == "" || cc.Password == "" {
					continue
				}
				accounts = append(accounts, map[string]any{
					"user": cc.Username,
					"pass": cc.Password,
				})
				index[cc.Username] = clientMeta{ClientID: cl.ClientID, InboundID: inb.InboundID}
			}
			entry["settings"] = map[string]any{
				"auth":     "password",
				"accounts": accounts,
				"udp":      true,
			}

		case "http":
			entry["protocol"] = "http"
			accounts := make([]map[string]any, 0, len(inb.Clients))
			for _, cl := range inb.Clients {
				if !cl.Enabled {
					continue
				}
				var cc ClientConfig
				_ = json.Unmarshal(cl.Config, &cc)
				if cc.Username == "" || cc.Password == "" {
					continue
				}
				accounts = append(accounts, map[string]any{
					"user": cc.Username,
					"pass": cc.Password,
				})
				index[cc.Username] = clientMeta{ClientID: cl.ClientID, InboundID: inb.InboundID}
			}
			entry["settings"] = map[string]any{
				"accounts": accounts,
			}
			if security == "tls" {
				entry["streamSettings"] = buildStreamSettings(settings.Stream)
			}

		case "dokodemo":
			entry["protocol"] = "dokodemo-door"
			dNet := settings.DokodemoNetwork
			if dNet == "" {
				dNet = "tcp,udp"
			}
			entry["settings"] = map[string]any{
				"address":        settings.DokodemoAddress,
				"port":           settings.DokodemoPort,
				"network":        dNet,
				"followRedirect": settings.DokodemoFollowRedirect,
			}

		default:
			continue
		}

		if settings.Sniffing.Enabled || (policy != nil && policy.BlockBitTorrent) {
			destOverride := settings.Sniffing.DestOverride
			if len(destOverride) == 0 {
				destOverride = []string{"http", "tls", "quic"}
			}
			entry["sniffing"] = map[string]any{
				"enabled":      true,
				"destOverride": destOverride,
				"metadataOnly": settings.Sniffing.MetadataOnly,
				"routeOnly":    settings.Sniffing.RouteOnly,
			}
		}

		xrayInbounds = append(xrayInbounds, entry)
	}

	xrayOutbounds := make([]map[string]any, 0, len(outbounds)+2)
	xrayOutbounds = append(xrayOutbounds,
		map[string]any{"tag": "direct", "protocol": "freedom"},
		map[string]any{"tag": "block", "protocol": "blackhole"},
	)

	enabledOutbounds := make(map[int64]bool, len(outbounds))
	for _, ob := range outbounds {
		if entry, ok := buildXrayOutboundEntry(ob); ok {
			xrayOutbounds = append(xrayOutbounds, entry)
			enabledOutbounds[ob.OutboundID] = true
		}
	}

	bridgeInbounds, xrayRules := buildIsolatedRoutingRulesWithPolicy(inbounds, enabledOutbounds, rules, policy)
	xrayInbounds = append(xrayInbounds, bridgeInbounds...)

	root := map[string]any{
		"log": map[string]any{
			"loglevel": "warning",
		},
		"stats": map[string]any{},
		"api": map[string]any{
			"tag":      "api",
			"services": []string{"StatsService"},
		},
		"policy": map[string]any{
			"levels": map[string]any{
				"0": map[string]any{
					"statsUserUplink":   true,
					"statsUserDownlink": true,
					"statsUserOnline":   true,
				},
			},
			"system": map[string]any{
				"statsInboundUplink":    true,
				"statsInboundDownlink":  true,
				"statsOutboundUplink":   true,
				"statsOutboundDownlink": true,
			},
		},
		"inbounds":  xrayInbounds,
		"outbounds": xrayOutbounds,
		"routing": map[string]any{
			"domainStrategy": "IPIfNonMatch",
			"rules":          xrayRules,
		},
	}

	raw, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	return raw, index, nil
}

func normalizeNetwork(netType string) string {
	n := strings.ToLower(strings.TrimSpace(netType))
	if n == "" || n == "tcp" {
		return "raw"
	}
	return n
}

func buildStreamSettingsWithProxy(s StreamSettings, acceptProxy bool) map[string]any {
	out := buildStreamSettings(s)
	network := normalizeNetwork(s.Network)
	if acceptProxy && (network == "raw" || network == "tcp" || network == "ws" || network == "grpc" || network == "xhttp") {
		sockopt, ok := out["sockopt"].(map[string]any)
		if !ok || sockopt == nil {
			sockopt = map[string]any{}
		}
		sockopt["acceptProxyProtocol"] = true
		out["sockopt"] = sockopt
	}
	return out
}

func buildStreamSettings(s StreamSettings) map[string]any {
	network := normalizeNetwork(s.Network)
	xrayNet := network
	if xrayNet == "raw" {
		xrayNet = "tcp"
	}
	security := strings.ToLower(strings.TrimSpace(s.Security))
	if security == "" {
		security = "none"
	}

	out := map[string]any{
		"network":  xrayNet,
		"security": security,
	}

	switch network {
	case "raw":
		rawObj := map[string]any{
			"acceptProxyProtocol": s.Raw.AcceptProxyProtocol,
		}
		if s.Raw.HeaderType == "http" && security != "reality" {
			reqPath := []string{"/"}
			if s.Raw.HTTPPath != "" {
				reqPath = []string{s.Raw.HTTPPath}
			}
			headers := map[string]any{}
			if s.Raw.HTTPHost != "" {
				headers["Host"] = []string{s.Raw.HTTPHost}
			}
			for k, v := range s.Raw.HTTPHeaders {
				headers[k] = []string{v}
			}
			rawObj["header"] = map[string]any{
				"type": "http",
				"request": map[string]any{
					"path":    reqPath,
					"headers": headers,
				},
			}
		} else {
			rawObj["header"] = map[string]any{"type": "none"}
		}
		out["tcpSettings"] = rawObj

	case "xhttp":
		mode := s.XHTTP.Mode
		if mode == "" {
			mode = "auto"
		}
		path := s.XHTTP.Path
		if path == "" {
			path = "/"
		}
		xObj := map[string]any{
			"path":        path,
			"mode":        mode,
			"noSSEHeader": s.XHTTP.NoSSEHeader,
		}
		if s.XHTTP.Host != "" {
			xObj["host"] = s.XHTTP.Host
		}
		if s.XHTTP.ScMaxEachPostBytes != "" {
			xObj["scMaxEachPostBytes"] = s.XHTTP.ScMaxEachPostBytes
		}
		if s.XHTTP.ScMinPostsIntervalMs != "" {
			xObj["scMinPostsIntervalMs"] = s.XHTTP.ScMinPostsIntervalMs
		}
		if s.XHTTP.XPaddingBytes != "" {
			xObj["xPaddingBytes"] = s.XHTTP.XPaddingBytes
		}
		out["xhttpSettings"] = xObj

	case "ws":
		path := s.WS.Path
		if path == "" {
			path = "/"
		}
		wsObj := map[string]any{
			"path":                path,
			"acceptProxyProtocol": s.WS.AcceptProxyProtocol,
		}
		if s.WS.Host != "" {
			wsObj["host"] = s.WS.Host
		}
		if len(s.WS.Headers) > 0 {
			wsObj["headers"] = s.WS.Headers
		}
		if s.WS.HeartbeatPeriod > 0 {
			wsObj["heartbeatPeriod"] = s.WS.HeartbeatPeriod
		}
		out["wsSettings"] = wsObj

	case "grpc":
		svc := s.GRPC.ServiceName
		if svc == "" {
			svc = "grpc"
		}
		gObj := map[string]any{
			"serviceName": svc,
			"multiMode":   s.GRPC.MultiMode,
		}
		if s.GRPC.Authority != "" {
			gObj["authority"] = s.GRPC.Authority
		}
		out["grpcSettings"] = gObj

	case "httpupgrade":
		path := s.HTTPUpgrade.Path
		if path == "" {
			path = "/"
		}
		hObj := map[string]any{
			"path":                path,
			"acceptProxyProtocol": s.HTTPUpgrade.AcceptProxyProtocol,
		}
		if s.HTTPUpgrade.Host != "" {
			hObj["host"] = s.HTTPUpgrade.Host
		}
		out["httpupgradeSettings"] = hObj

	case "kcp":
		mtu := s.KCP.MTU
		if mtu <= 0 {
			mtu = 1350
		}
		tti := s.KCP.TTI
		if tti <= 0 {
			tti = 50
		}
		upCap := s.KCP.UplinkCapacity
		if upCap <= 0 {
			upCap = 5
		}
		downCap := s.KCP.DownlinkCapacity
		if downCap <= 0 {
			downCap = 20
		}
		hdrType := s.KCP.HeaderType
		if hdrType == "" {
			hdrType = "none"
		}
		kObj := map[string]any{
			"mtu":              mtu,
			"tti":              tti,
			"uplinkCapacity":   upCap,
			"downlinkCapacity": downCap,
			"congestion":       s.KCP.Congestion,
			"header":           map[string]any{"type": hdrType},
		}
		if s.KCP.Seed != "" {
			kObj["seed"] = s.KCP.Seed
		}
		out["kcpSettings"] = kObj
	}

	switch security {
	case "tls":
		tlsObj := map[string]any{
			"rejectUnknownSni": s.TLS.RejectUnknownSNI,
		}
		if s.TLS.ServerName != "" {
			tlsObj["serverName"] = s.TLS.ServerName
		}
		if len(s.TLS.ALPN) > 0 {
			tlsObj["alpn"] = s.TLS.ALPN
		}
		if s.TLS.MinVersion != "" {
			tlsObj["minVersion"] = s.TLS.MinVersion
		}
		if s.TLS.MaxVersion != "" {
			tlsObj["maxVersion"] = s.TLS.MaxVersion
		}
		if s.TLS.CipherSuites != "" {
			tlsObj["cipherSuites"] = s.TLS.CipherSuites
		}
		if s.TLS.OCSPStapling > 0 {
			tlsObj["ocspStapling"] = s.TLS.OCSPStapling
		}
		if s.TLS.CertMode == "inline" && s.TLS.CertInline != "" && s.TLS.KeyInline != "" {
			tlsObj["certificates"] = []map[string]any{
				{
					"certificate": strings.Split(strings.TrimSpace(s.TLS.CertInline), "\n"),
					"key":         strings.Split(strings.TrimSpace(s.TLS.KeyInline), "\n"),
				},
			}
		} else if s.TLS.CertFile != "" && s.TLS.KeyFile != "" {
			tlsObj["certificates"] = []map[string]any{
				{
					"certificateFile": s.TLS.CertFile,
					"keyFile":         s.TLS.KeyFile,
				},
			}
		}
		out["tlsSettings"] = tlsObj

	case "reality":
		dest := s.Reality.Dest
		if dest == "" {
			dest = "www.microsoft.com:443"
		}
		snames := s.Reality.ServerNames
		if len(snames) == 0 {
			hostOnly, _, _ := strings.Cut(dest, ":")
			snames = []string{hostOnly}
		}
		shortIDs := s.Reality.ShortIds
		if len(shortIDs) == 0 {
			shortIDs = []string{""}
		}
		rObj := map[string]any{
			"show":        s.Reality.Show,
			"dest":        dest,
			"xver":        s.Reality.Xver,
			"serverNames": snames,
			"privateKey":  s.Reality.PrivateKey,
			"shortIds":    shortIDs,
		}
		if s.Reality.MaxTimeDiff > 0 {
			rObj["maxTimeDiff"] = s.Reality.MaxTimeDiff
		}
		if s.Reality.MinClientVer != "" {
			rObj["minClientVer"] = s.Reality.MinClientVer
		}
		if s.Reality.MaxClientVer != "" {
			rObj["maxClientVer"] = s.Reality.MaxClientVer
		}
		out["realitySettings"] = rObj
	}

	sock := map[string]any{}
	if s.Sockopt.TCPFastOpen {
		sock["tcpFastOpen"] = true
	}
	if s.Sockopt.TProxy != "" && s.Sockopt.TProxy != "off" {
		sock["tproxy"] = s.Sockopt.TProxy
	}
	if s.Sockopt.Mark > 0 {
		sock["mark"] = s.Sockopt.Mark
	}
	if s.Sockopt.AcceptProxyProtocol && CanAcceptProxyProtocol(network) {
		sock["acceptProxyProtocol"] = true
	}
	if s.Sockopt.TCPKeepAliveInterval > 0 {
		sock["tcpKeepAliveInterval"] = s.Sockopt.TCPKeepAliveInterval
	}
	if s.Sockopt.TCPCongestion != "" && s.Sockopt.TCPCongestion != "default" {
		sock["tcpcongestion"] = s.Sockopt.TCPCongestion
	}
	if len(sock) > 0 {
		out["sockopt"] = sock
	}

	return out
}

func (m *Manager) Status() EngineStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return EngineStatus{
		Running:        m.running,
		LastError:      m.lastError,
		ActiveInbounds: m.activeInbounds,
	}
}

func (m *Manager) Reconcile(inbounds []agenthub.SyncInbound) error {
	return m.ReconcileState(inbounds, nil, nil)
}

func (m *Manager) ReconcileState(
	inbounds []agenthub.SyncInbound,
	outbounds []agenthub.SyncOutbound,
	rules []agenthub.SyncRoutingRule,
) error {
	return m.ReconcileStateWithPolicy(inbounds, outbounds, rules, DefaultStealthAlias, nil)
}

func TempConfigPath(configPath string) string {
	dir := filepath.Dir(configPath)
	base := filepath.Base(configPath)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	if stem == "" {
		stem = "xray"
	}
	return filepath.Join(dir, stem+".tmp.json")
}

func BuildTestArgs(tmpPath string) []string {
	return []string{"run", "-test", "-format", "json", "-c", tmpPath}
}

func BuildRunArgs(configPath string) []string {
	return []string{"run", "-format", "json", "-c", configPath}
}

func (m *Manager) BinaryVersion() string {
	m.mu.Lock()
	bin := m.binaryPath
	alias := m.engineAlias
	m.mu.Unlock()
	if bin == "" {
		bin = StealthBinaryPath(alias)
	}
	return DetectBinaryVersion(bin)
}

func (m *Manager) SetMasterRelay(baseURL string, tlsCfg *tls.Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.masterBaseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if tlsCfg != nil {
		m.masterTLSConfig = tlsCfg.Clone()
	} else {
		m.masterTLSConfig = nil
	}
}

func (m *Manager) InstallVersion(ctx context.Context, targetVersion string) (string, error) {
	return m.InstallVersionWithRelay(ctx, targetVersion, "")
}

func (m *Manager) InstallVersionWithRelay(ctx context.Context, targetVersion, masterArtifactURL string) (string, error) {
	m.mu.Lock()
	alias := m.engineAlias
	binPath := m.binaryPath
	baseURL := m.masterBaseURL
	tlsCfg := m.masterTLSConfig
	m.mu.Unlock()

	if binPath == "" {
		binPath = StealthBinaryPath(alias)
	}
	var opts *InstallOptions
	if baseURL != "" {
		ver := strings.TrimSpace(targetVersion)
		if ver == "" {
			ver = "latest"
		}
		mappedArch, aErr := selfupdate.MapArch(runtime.GOARCH)
		if aErr != nil {
			mappedArch = "amd64"
		}
		fullMasterURL := strings.TrimSpace(masterArtifactURL)
		if fullMasterURL == "" {
			fullMasterURL = fmt.Sprintf("%s/agent/artifacts/xray/%s/%s", baseURL, ver, mappedArch)
		} else if !strings.HasPrefix(fullMasterURL, "https://") && !strings.HasPrefix(fullMasterURL, "http://") {
			if !strings.HasPrefix(fullMasterURL, "/") {
				fullMasterURL = "/" + fullMasterURL
			}
			fullMasterURL = baseURL + fullMasterURL
		}
		opts = &InstallOptions{
			MasterArtifactURL: fullMasterURL,
		}
		if tlsCfg != nil {
			opts.MasterHTTPClient = selfupdate.NewStreamingHTTPClient(tlsCfg)
		}
	}
	installedPath, err := InstallXrayVersionWithOptions(ctx, targetVersion, binPath, opts)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	m.binaryPath = installedPath
	m.lastConfigRaw = nil
	m.stopLocked()
	m.mu.Unlock()
	return DetectBinaryVersion(installedPath), nil
}

func (m *Manager) ForceRestart() {
	m.mu.Lock()
	m.lastConfigRaw = nil
	m.stopLocked()
	m.mu.Unlock()
}

func (m *Manager) ReconcileStateWithPolicy(
	inbounds []agenthub.SyncInbound,
	outbounds []agenthub.SyncOutbound,
	rules []agenthub.SyncRoutingRule,
	engineAlias string,
	policy *agenthub.AntiBanPolicy,
) error {
	raw, index, err := BuildFullConfigWithPolicy(inbounds, outbounds, rules, m.apiPort, policy)
	if err != nil {
		m.mu.Lock()
		m.lastError = err.Error()
		m.mu.Unlock()
		return err
	}

	cleanAlias := ValidateEngineAlias(engineAlias)
	enabledCount := 0
	tcpPortsToVerify := make([]int, 0)
	for _, inb := range inbounds {
		if inb.Engine == "xray" && inb.Enabled {
			enabledCount++
			if inb.Protocol != "hysteria2" && inb.ListenPort > 0 {
				tcpPortsToVerify = append(tcpPortsToVerify, inb.ListenPort)
			}
		}
	}
	hasInbounds := enabledCount > 0
	if !hasInbounds {
		for _, r := range rules {
			if r.Enabled && r.InboundEngine == "kernel_wg" {
				hasInbounds = true
				break
			}
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.clientIndex = index
	m.activeInbounds = enabledCount
	aliasChanged := cleanAlias != m.engineAlias
	m.engineAlias = cleanAlias

	if !aliasChanged && bytes.Equal(m.lastConfigRaw, raw) && m.running && m.cmd != nil && m.cmd.Process != nil {
		return nil
	}

	if err := os.MkdirAll(filepath.Dir(m.configPath), 0o700); err != nil {
		m.lastError = "create xray dir: " + err.Error()
		return fmt.Errorf("create xray dir: %w", err)
	}
	tmpPath := TempConfigPath(m.configPath)
	if err := os.WriteFile(tmpPath, raw, 0o600); err != nil {
		m.lastError = "write xray temp config: " + err.Error()
		return fmt.Errorf("write xray temp config: %w", err)
	}

	if !hasInbounds {
		_ = os.Rename(tmpPath, m.configPath)
		m.lastConfigRaw = raw
		m.stopLocked()
		m.lastError = ""
		return nil
	}

	binPath, lookErr := EnsureBinaryWithAlias(context.Background(), m.binaryPath, cleanAlias)
	if lookErr != nil {
		_ = os.Remove(tmpPath)
		m.running = false
		m.lastError = "engine binary unavailable: " + lookErr.Error()
		return fmt.Errorf("engine binary not found: %w", lookErr)
	}
	m.binaryPath = binPath

	xrayEnv := append(os.Environ(), "XRAY_LOCATION_ASSET="+ResolveAssetDir())
	testCmd := exec.Command(binPath, BuildTestArgs(tmpPath)...)
	testCmd.Env = xrayEnv
	if out, testErr := testCmd.CombinedOutput(); testErr != nil {
		_ = os.Remove(tmpPath)
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = testErr.Error()
		}
		if len(msg) > 400 {
			msg = msg[:400]
		}
		m.lastError = "xray config validation failed: " + msg
		return fmt.Errorf("xray config test failed: %s", msg)
	}

	if err := os.Rename(tmpPath, m.configPath); err != nil {
		m.lastError = "atomic rename xray config: " + err.Error()
		return fmt.Errorf("atomic rename xray config: %w", err)
	}
	m.lastConfigRaw = raw

	m.stopLocked()

	stderrBuf := &boundedBuffer{max: 4096}
	cmd := exec.Command(binPath, BuildRunArgs(m.configPath)...)
	cmd.Env = xrayEnv
	cmd.Stderr = stderrBuf
	if err := cmd.Start(); err != nil {
		m.running = false
		m.lastError = "start xray: " + err.Error()
		return fmt.Errorf("start xray: %w", err)
	}

	m.cmd = cmd
	m.running = true
	m.lastError = ""

	exitCh := make(chan error, 1)
	go func(c *exec.Cmd, buf *boundedBuffer) {
		waitErr := c.Wait()
		exitCh <- waitErr
		m.mu.Lock()
		if m.cmd == c {
			m.running = false
			m.cmd = nil
			if waitErr != nil {
				detail := buf.String()
				if detail != "" {
					m.lastError = "xray exited: " + detail
				} else {
					m.lastError = "xray exited: " + waitErr.Error()
				}
			}
		}
		m.mu.Unlock()
	}(cmd, stderrBuf)

	if err := verifyXrayStarted(exitCh, stderrBuf, tcpPortsToVerify); err != nil {
		m.lastError = err.Error()
		m.running = false
		return err
	}
	return nil
}

func verifyXrayStarted(exitCh <-chan error, stderrBuf *boundedBuffer, tcpPorts []int) error {
	deadline := time.Now().Add(1500 * time.Millisecond)
	for {
		select {
		case err := <-exitCh:
			detail := stderrBuf.String()
			if detail != "" {
				return fmt.Errorf("xray failed to start: %s", detail)
			}
			if err != nil {
				return fmt.Errorf("xray exited immediately: %w", err)
			}
			return fmt.Errorf("xray exited unexpectedly")
		default:
		}
		if len(tcpPorts) == 0 {
			time.Sleep(150 * time.Millisecond)
			select {
			case err := <-exitCh:
				detail := stderrBuf.String()
				if detail != "" {
					return fmt.Errorf("xray failed to start: %s", detail)
				}
				return fmt.Errorf("xray exited immediately: %v", err)
			default:
				return nil
			}
		}
		allBound := true
		for _, port := range tcpPorts {
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 150*time.Millisecond)
			if err != nil {
				allBound = false
				break
			}
			_ = conn.Close()
		}
		if allBound {
			return nil
		}
		if time.Now().After(deadline) {
			detail := stderrBuf.String()
			if detail != "" {
				return fmt.Errorf("xray port bind timeout: %s", detail)
			}
			return fmt.Errorf("xray started but inbound port %d not listening", tcpPorts[0])
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (m *Manager) stopLocked() {
	if m.cmd != nil && m.cmd.Process != nil {
		_ = m.cmd.Process.Kill()
		m.cmd = nil
	}
	m.running = false
}

func (m *Manager) StopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()
}
