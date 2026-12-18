package xray

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"mixgate/internal/agenthub"
)

type clientMeta struct {
	ClientID  int64
	InboundID int64
}

type Manager struct {
	binaryPath string
	configPath string
	apiPort    int

	mu            sync.Mutex
	cmd           *exec.Cmd
	lastConfigRaw []byte
	clientIndex   map[string]clientMeta
}

func NewManager(dataDir, binaryPath string, apiPort int) *Manager {
	if binaryPath == "" {
		binaryPath = "xray"
	}
	if apiPort <= 0 {
		apiPort = 10085
	}
	return &Manager{
		binaryPath:  binaryPath,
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
			_ = json.Unmarshal(inb.Settings, &settings)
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
			entry["streamSettings"] = buildStreamSettings(settings.Stream)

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
				})
				index[cl.EmailOrName] = clientMeta{ClientID: cl.ClientID, InboundID: inb.InboundID}
			}
			entry["settings"] = map[string]any{"clients": clients}
			entry["streamSettings"] = buildStreamSettings(settings.Stream)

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
				})
				index[cl.EmailOrName] = clientMeta{ClientID: cl.ClientID, InboundID: inb.InboundID}
			}
			protoSettings := map[string]any{"clients": clients}
			if len(settings.Fallbacks) > 0 {
				protoSettings["fallbacks"] = settings.Fallbacks
			}
			entry["settings"] = protoSettings
			entry["streamSettings"] = buildStreamSettings(settings.Stream)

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
			entry["streamSettings"] = buildStreamSettings(settings.Stream)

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

		if settings.Sniffing.Enabled {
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

	bridgeInbounds, xrayRules := buildIsolatedRoutingRules(inbounds, enabledOutbounds, rules)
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
				},
			},
			"system": map[string]any{
				"statsInboundUplink":   true,
				"statsInboundDownlink": true,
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

func buildStreamSettings(s StreamSettings) map[string]any {
	network := normalizeNetwork(s.Network)
	security := strings.ToLower(strings.TrimSpace(s.Security))
	if security == "" {
		security = "none"
	}

	out := map[string]any{
		"network":  network,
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
		out["rawSettings"] = rawObj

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

func (m *Manager) Reconcile(inbounds []agenthub.SyncInbound) error {
	return m.ReconcileState(inbounds, nil, nil)
}

func (m *Manager) ReconcileState(
	inbounds []agenthub.SyncInbound,
	outbounds []agenthub.SyncOutbound,
	rules []agenthub.SyncRoutingRule,
) error {
	raw, index, err := BuildFullConfig(inbounds, outbounds, rules, m.apiPort)
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.clientIndex = index

	if bytes.Equal(m.lastConfigRaw, raw) && m.cmd != nil && m.cmd.Process != nil {
		return nil
	}

	if err := os.MkdirAll(filepath.Dir(m.configPath), 0o700); err != nil {
		return fmt.Errorf("create xray dir: %w", err)
	}
	tmpPath := m.configPath + ".tmp"
	if err := os.WriteFile(tmpPath, raw, 0o600); err != nil {
		return fmt.Errorf("write xray temp config: %w", err)
	}
	if err := os.Rename(tmpPath, m.configPath); err != nil {
		return fmt.Errorf("atomic rename xray config: %w", err)
	}
	m.lastConfigRaw = raw

	hasInbounds := false
	for _, inb := range inbounds {
		if inb.Engine == "xray" && inb.Enabled {
			hasInbounds = true
			break
		}
	}
	if !hasInbounds {
		for _, r := range rules {
			if r.Enabled && r.InboundEngine == "kernel_wg" {
				hasInbounds = true
				break
			}
		}
	}

	if m.cmd != nil && m.cmd.Process != nil {
		_ = m.cmd.Process.Kill()
		_, _ = m.cmd.Process.Wait()
		m.cmd = nil
	}
	if !hasInbounds {
		return nil
	}

	binPath, lookErr := exec.LookPath(m.binaryPath)
	if lookErr != nil {
		return fmt.Errorf("xray binary not found: %w", lookErr)
	}
	cmd := exec.Command(binPath, "run", "-c", m.configPath)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start xray: %w", err)
	}
	m.cmd = cmd
	return nil
}

func (m *Manager) CollectStats() []agenthub.PeerTrafficStat {
	m.mu.Lock()
	indexCopy := make(map[string]clientMeta, len(m.clientIndex))
	for k, v := range m.clientIndex {
		indexCopy[k] = v
	}
	apiPort := m.apiPort
	binName := m.binaryPath
	m.mu.Unlock()

	if len(indexCopy) == 0 {
		return nil
	}
	binPath, err := exec.LookPath(binName)
	if err != nil {
		return nil
	}
	out, err := exec.Command(binPath, "api", "statsquery", fmt.Sprintf("--server=127.0.0.1:%d", apiPort), "-pattern", "user>>>").Output()
	if err != nil {
		return nil
	}

	var parsed struct {
		Stat []struct {
			Name  string `json:"name"`
			Value int64  `json:"value"`
		} `json:"stat"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		return nil
	}

	agg := make(map[int64]*agenthub.PeerTrafficStat)
	for _, item := range parsed.Stat {
		parts := strings.Split(item.Name, ">>>")
		if len(parts) != 4 || parts[0] != "user" || parts[2] != "traffic" {
			continue
		}
		meta, ok := indexCopy[parts[1]]
		if !ok {
			continue
		}
		st, exists := agg[meta.ClientID]
		if !exists {
			st = &agenthub.PeerTrafficStat{
				ClientID:   meta.ClientID,
				InboundID:  meta.InboundID,
				Identifier: parts[1],
				Online:     item.Value > 0,
			}
			agg[meta.ClientID] = st
		}
		if parts[3] == "downlink" {
			st.RxBytes += item.Value
		} else if parts[3] == "uplink" {
			st.TxBytes += item.Value
		}
		if item.Value > 0 {
			st.Online = true
		}
	}

	res := make([]agenthub.PeerTrafficStat, 0, len(agg))
	for _, s := range agg {
		res = append(res, *s)
	}
	return res
}

func (m *Manager) StopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cmd != nil && m.cmd.Process != nil {
		_ = m.cmd.Process.Kill()
		_, _ = m.cmd.Process.Wait()
		m.cmd = nil
	}
}
