package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"strings"

	"golang.org/x/crypto/curve25519"

	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/models"
	"mixgate/internal/netprobe"
)

type autoConfigAnalyzeRequest struct {
	ForeignNodeID  flexInt64  `json:"foreign_node_id"`
	IranNodeID     *flexInt64 `json:"iran_node_id"`
	DesiredProfile string     `json:"desired_profile"`
}

type autoConfigRecommendedInbound struct {
	Tag        string         `json:"tag"`
	Protocol   string         `json:"protocol"`
	ListenPort int            `json:"listen_port"`
	MTU        int            `json:"mtu,omitempty"`
	DNS        string         `json:"dns,omitempty"`
	RealitySNI string         `json:"reality_sni,omitempty"`
	RealityRTT int            `json:"reality_rtt_ms,omitempty"`
	Settings   map[string]any `json:"settings,omitempty"`
}

type autoConfigRecommendedTunnel struct {
	Name          string  `json:"name"`
	IranNodeID    int64   `json:"iran_node_id"`
	IranNodeName  string  `json:"iran_node_name"`
	Mode          string  `json:"mode"`
	ListenPort    int     `json:"listen_port"`
	TargetPort    int     `json:"target_port"`
	TransportPort int     `json:"transport_port"`
	MTU           int     `json:"mtu"`
	KeepaliveSec  int     `json:"keepalive_sec"`
	MuxConns      int     `json:"mux_conns"`
	ObfsTLS       bool    `json:"obfs_tls"`
	MeasuredRTTMs float64 `json:"measured_rtt_ms"`
}

type autoConfigPlan struct {
	DesiredProfile     string                         `json:"desired_profile"`
	ForeignNodeID      int64                          `json:"foreign_node_id"`
	ForeignNodeName    string                         `json:"foreign_node_name"`
	ForeignNodeHost    string                         `json:"foreign_node_host"`
	IranNodeID         *int64                         `json:"iran_node_id"`
	IranNodeName       string                         `json:"iran_node_name,omitempty"`
	OptimalMTU         int                            `json:"optimal_mtu"`
	FastestDNS         []string                       `json:"fastest_dns"`
	DNSProbes          []netprobe.DNSProbeResult      `json:"dns_probes"`
	ProbeSource        string                         `json:"probe_source"`
	RecommendedInbounds []autoConfigRecommendedInbound `json:"recommended_inbounds"`
	RecommendedTunnel  *autoConfigRecommendedTunnel   `json:"recommended_tunnel,omitempty"`
	Explanations       map[string]string              `json:"explanations"`
}

type autoConfigApplyRequest struct {
	ForeignNodeID   flexInt64  `json:"foreign_node_id"`
	IranNodeID      *flexInt64 `json:"iran_node_id"`
	DesiredProfile  string     `json:"desired_profile"`
	PrimaryPort     int        `json:"primary_port"`
	SecondaryPort   int        `json:"secondary_port"`
	TunnelListenPort int       `json:"tunnel_listen_port"`
	TunnelMode      string     `json:"tunnel_mode"`
	MTU             int        `json:"mtu"`
	DNS             string     `json:"dns"`
	RealitySNI      string     `json:"reality_sni"`
	AutoCreateHost  *bool      `json:"auto_create_host"`
}

func (s *Server) handleAutoConfigAnalyze(w http.ResponseWriter, r *http.Request) {
	var req autoConfigAnalyzeRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid auto-config request")
		return
	}

	profile := normalizeAutoConfigProfile(req.DesiredProfile)
	if profile == "" {
		writeError(w, http.StatusBadRequest, "desired_profile must be kernel_wireguard, amneziawg, vless_reality, or hybrid_wg_reality")
		return
	}

	foreignNode, err := s.store.GetNodeByID(r.Context(), int64(req.ForeignNodeID))
	if err != nil {
		writeError(w, http.StatusNotFound, "foreign node not found")
		return
	}
	if foreignNode.NodeRole == models.NodeRoleMixel {
		writeError(w, http.StatusBadRequest, "foreign_node_id must be a node_mix VPN server")
		return
	}

	var iranNode *models.Node
	if req.IranNodeID != nil && int64(*req.IranNodeID) > 0 {
		n, err := s.store.GetNodeByID(r.Context(), int64(*req.IranNodeID))
		if err != nil {
			writeError(w, http.StatusNotFound, "iran relay server not found")
			return
		}
		if n.NodeRole != models.NodeRoleMixel {
			writeError(w, http.StatusBadRequest, "iran_node_id must be a mixel Iran relay server")
			return
		}
		iranNode = n
	}

	plan, err := s.buildAutoConfigPlan(r.Context(), foreignNode, iranNode, profile)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to analyze configuration: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"plan": plan})
}

func (s *Server) handleAutoConfigApply(w http.ResponseWriter, r *http.Request) {
	var req autoConfigApplyRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid auto-config apply request")
		return
	}

	profile := normalizeAutoConfigProfile(req.DesiredProfile)
	if profile == "" {
		writeError(w, http.StatusBadRequest, "desired_profile must be kernel_wireguard, amneziawg, vless_reality, or hybrid_wg_reality")
		return
	}

	foreignNode, err := s.store.GetNodeByID(r.Context(), int64(req.ForeignNodeID))
	if err != nil {
		writeError(w, http.StatusNotFound, "foreign node not found")
		return
	}
	if foreignNode.NodeRole == models.NodeRoleMixel {
		writeError(w, http.StatusBadRequest, "foreign_node_id must be a node_mix VPN server")
		return
	}

	var iranNode *models.Node
	if req.IranNodeID != nil && int64(*req.IranNodeID) > 0 {
		n, err := s.store.GetNodeByID(r.Context(), int64(*req.IranNodeID))
		if err != nil {
			writeError(w, http.StatusNotFound, "iran relay server not found")
			return
		}
		if n.NodeRole != models.NodeRoleMixel {
			writeError(w, http.StatusBadRequest, "iran_node_id must be a mixel Iran relay server")
			return
		}
		iranNode = n
	}

	plan, err := s.buildAutoConfigPlan(r.Context(), foreignNode, iranNode, profile)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to build auto-config plan: "+err.Error())
		return
	}

	if req.MTU >= 576 && req.MTU <= 1500 {
		plan.OptimalMTU = req.MTU
	}
	dnsStr := strings.TrimSpace(req.DNS)
	if dnsStr == "" {
		dnsStr = strings.Join(plan.FastestDNS, ", ")
	}
	if req.PrimaryPort > 0 && req.PrimaryPort <= 65535 && len(plan.RecommendedInbounds) > 0 {
		plan.RecommendedInbounds[0].ListenPort = req.PrimaryPort
	}
	if req.SecondaryPort > 0 && req.SecondaryPort <= 65535 && len(plan.RecommendedInbounds) > 1 {
		plan.RecommendedInbounds[1].ListenPort = req.SecondaryPort
	}
	if req.RealitySNI != "" {
		for idx := range plan.RecommendedInbounds {
			if plan.RecommendedInbounds[idx].Protocol == "vless" {
				plan.RecommendedInbounds[idx].RealitySNI = strings.TrimSpace(req.RealitySNI)
			}
		}
	}

	createdInbounds := make([]models.Inbound, 0, len(plan.RecommendedInbounds))
	createdHosts := make([]models.InboundHost, 0, len(plan.RecommendedInbounds))

	for _, rec := range plan.RecommendedInbounds {
		settingsObj, err := buildAutoInboundSettings(rec, plan.OptimalMTU, dnsStr)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to generate inbound settings: "+err.Error())
			return
		}
		rawSettings, _ := json.Marshal(settingsObj)
		normalized, err := normalizeAndValidateInboundSettings(rec.Protocol, rawSettings)
		if err != nil {
			writeError(w, http.StatusBadRequest, "auto-generated settings invalid: "+err.Error())
			return
		}
		engine, err := database.EngineForProtocol(rec.Protocol)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		uniqueTag := s.uniqueAutoTag(r.Context(), foreignNode.ID, rec.Tag)
		inb := &models.Inbound{
			NodeID:       foreignNode.ID,
			Tag:          uniqueTag,
			Protocol:     rec.Protocol,
			Engine:       engine,
			ListenPort:   rec.ListenPort,
			SettingsJSON: normalized,
			Enabled:      true,
		}
		inbID, err := s.store.CreateInbound(r.Context(), inb)
		if err != nil {
			writeError(w, http.StatusConflict, "failed to create inbound: "+err.Error())
			return
		}
		savedInb, err := s.store.GetInboundByID(r.Context(), inbID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to reload created inbound")
			return
		}
		createdInbounds = append(createdInbounds, *savedInb)
	}

	autoHost := true
	if req.AutoCreateHost != nil {
		autoHost = *req.AutoCreateHost
	}

	var createdTunnel *models.Tunnel
	if iranNode != nil && len(createdInbounds) > 0 && plan.RecommendedTunnel != nil {
		primaryInb := createdInbounds[0]
		mode := plan.RecommendedTunnel.Mode
		if req.TunnelMode == "udp_direct" || req.TunnelMode == "udp_reverse" || req.TunnelMode == "tcp_mux" || req.TunnelMode == "faketcp" {
			mode = req.TunnelMode
		}
		listenPort := plan.RecommendedTunnel.ListenPort
		if req.TunnelListenPort > 0 && req.TunnelListenPort <= 65535 {
			listenPort = req.TunnelListenPort
		}
		psk, err := crypto.RandomTokenHex(32)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to generate tunnel psk")
			return
		}
		tunName := s.uniqueAutoTunnelName(r.Context(), fmt.Sprintf("%s-%s", iranNode.Name, primaryInb.Tag))
		tun := &models.Tunnel{
			Name:          tunName,
			IranNodeID:    iranNode.ID,
			ForeignNodeID: foreignNode.ID,
			InboundID:     &primaryInb.ID,
			Mode:          mode,
			Protocol:      "udp",
			ListenPort:    listenPort,
			TargetPort:    primaryInb.ListenPort,
			TransportPort: plan.RecommendedTunnel.TransportPort,
			MTU:           plan.OptimalMTU,
			KeepaliveSec:  25,
			PSK:           psk,
			Config: models.TunnelConfig{
				MuxConns: 4,
				ObfsTLS:  mode == "tcp_mux",
			},
			Enabled: true,
			Status:  "pending",
		}
		if autoHost {
			h, hErr := s.store.CreateInboundHost(r.Context(), &models.InboundHost{
				InboundID: primaryInb.ID,
				Remark:    fmt.Sprintf("%s (%s Tunnel)", primaryInb.Tag, iranNode.Name),
				Address:   iranNode.Host,
				Port:      listenPort,
				Security:  "same",
				Enabled:   true,
			})
			if hErr == nil && h != nil {
				tun.Config.AutoHostID = h.ID
				createdHosts = append(createdHosts, *h)
			}
		}
		savedTun, err := s.store.CreateTunnel(r.Context(), tun)
		if err != nil {
			writeError(w, http.StatusConflict, "failed to create tunnel: "+err.Error())
			return
		}
		createdTunnel = savedTun
		s.pushTunnelSync(r.Context(), iranNode.ID, foreignNode.ID)
	} else if autoHost {
		for _, inb := range createdInbounds {
			h, hErr := s.store.CreateInboundHost(r.Context(), &models.InboundHost{
				InboundID: inb.ID,
				Remark:    fmt.Sprintf("%s (%s Direct)", inb.Tag, foreignNode.Name),
				Address:   foreignNode.Host,
				Port:      inb.ListenPort,
				Security:  "same",
				Enabled:   true,
			})
			if hErr == nil && h != nil {
				createdHosts = append(createdHosts, *h)
			}
		}
	}

	s.pushNodeSync(r.Context(), foreignNode.ID)

	writeJSON(w, http.StatusCreated, map[string]any{
		"inbounds": createdInbounds,
		"tunnel":   createdTunnel,
		"hosts":    createdHosts,
		"plan":     plan,
	})
}

func (s *Server) buildAutoConfigPlan(ctx context.Context, foreignNode, iranNode *models.Node, profile string) (*autoConfigPlan, error) {
	usedForeign, err := s.store.UsedPortsOnNode(ctx, foreignNode.ID)
	if err != nil {
		return nil, err
	}
	candidatePorts := generateCandidatePorts(usedForeign, 6)

	probeReq := netprobe.NetworkProbeRequest{
		CandidatePorts: candidatePorts,
		DNSServers:     []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"},
		TimeoutMs:      1500,
	}
	if iranNode != nil {
		probeReq.PeerHost = iranNode.Host
	}

	probeSource := "master"
	var netRes netprobe.NetworkProbeResult
	if s.hub != nil && s.hub.IsNodeConnected(foreignNode.ID) {
		if res, err := s.hub.ProbeNetworkOnNode(ctx, foreignNode.ID, probeReq); err == nil {
			netRes = res
			probeSource = "node"
		} else {
			netRes = netprobe.ProbeNetwork(ctx, probeReq)
		}
	} else {
		netRes = netprobe.ProbeNetwork(ctx, probeReq)
	}

	var iranNetRes netprobe.NetworkProbeResult
	if iranNode != nil {
		iranReq := netprobe.NetworkProbeRequest{
			PeerHost:   foreignNode.Host,
			PeerPort:   443,
			DNSServers: []string{"1.1.1.1", "8.8.8.8"},
			TimeoutMs:  1500,
		}
		if s.hub != nil && s.hub.IsNodeConnected(iranNode.ID) {
			if res, err := s.hub.ProbeNetworkOnNode(ctx, iranNode.ID, iranReq); err == nil {
				iranNetRes = res
			}
		}
	}

	fastestDNS := make([]string, 0, 2)
	for _, d := range netRes.DNSResults {
		if d.Reachable && len(fastestDNS) < 2 {
			fastestDNS = append(fastestDNS, d.Server)
		}
	}
	if len(fastestDNS) == 0 {
		fastestDNS = []string{"1.1.1.1", "8.8.8.8"}
	}

	freePorts := netRes.FreePorts
	if len(freePorts) < 2 {
		freePorts = candidatePorts
	}
	primaryPort := freePorts[0]
	secondaryPort := freePorts[1]

	tunnelMode := ""
	if iranNode != nil {
		if iranNetRes.PeerReach && iranNetRes.PeerRTTMs > 0 && iranNetRes.PeerRTTMs < 65 {
			tunnelMode = "udp_reverse"
		} else {
			tunnelMode = "tcp_mux"
		}
	}

	optimalMTU := computeOptimalMTU(profile, tunnelMode)

	realitySNI := "www.microsoft.com"
	realityRTT := 0
	if profile == "vless_reality" || profile == "hybrid_wg_reality" {
		targets := []string{"www.microsoft.com:443", "www.apple.com:443", "www.cloudflare.com:443", "www.google.com:443"}
		var rResults []netprobe.RealityProbeResult
		if s.hub != nil && s.hub.IsNodeConnected(foreignNode.ID) {
			if res, err := s.hub.ProbeRealityOnNode(ctx, foreignNode.ID, targets, 0, 2000); err == nil {
				rResults = res
			}
		}
		if len(rResults) == 0 {
			rResults = netprobe.ProbeRealityTargets(ctx, targets, netprobe.ProbeOptions{Timeout: 1500 * 1e6})
		}
		for _, r := range rResults {
			if r.Reachable && r.TLS13 && r.H2 {
				realitySNI = r.Domain
				realityRTT = int(r.PingMs)
				break
			}
		}
	}

	inbounds := make([]autoConfigRecommendedInbound, 0, 2)
	switch profile {
	case "kernel_wireguard":
		inbounds = append(inbounds, autoConfigRecommendedInbound{
			Tag:        "auto-wg",
			Protocol:   "wireguard",
			ListenPort: primaryPort,
			MTU:        optimalMTU,
			DNS:        strings.Join(fastestDNS, ", "),
		})
	case "amneziawg":
		inbounds = append(inbounds, autoConfigRecommendedInbound{
			Tag:        "auto-awg",
			Protocol:   "amneziawg",
			ListenPort: primaryPort,
			MTU:        optimalMTU,
			DNS:        strings.Join(fastestDNS, ", "),
		})
	case "vless_reality":
		inbounds = append(inbounds, autoConfigRecommendedInbound{
			Tag:        "auto-vless-reality",
			Protocol:   "vless",
			ListenPort: primaryPort,
			RealitySNI: realitySNI,
			RealityRTT: realityRTT,
		})
	case "hybrid_wg_reality":
		inbounds = append(inbounds,
			autoConfigRecommendedInbound{
				Tag:        "auto-awg-hybrid",
				Protocol:   "amneziawg",
				ListenPort: primaryPort,
				MTU:        optimalMTU,
				DNS:        strings.Join(fastestDNS, ", "),
			},
			autoConfigRecommendedInbound{
				Tag:        "auto-vless-reality",
				Protocol:   "vless",
				ListenPort: secondaryPort,
				RealitySNI: realitySNI,
				RealityRTT: realityRTT,
			},
		)
	}

	explanations := map[string]string{
		"port": fmt.Sprintf("Selected clean non-conflicting port %d verified against existing node inbounds and tunnels.", primaryPort),
		"mtu":  fmt.Sprintf("Set optimal MTU to %d bytes for %s to prevent fragmentation.", optimalMTU, profile),
		"dns":  fmt.Sprintf("Selected fastest responsive DNS resolvers (%s) based on live latency probes.", strings.Join(fastestDNS, ", ")),
	}

	var recTunnel *autoConfigRecommendedTunnel
	var iranIDPtr *int64
	iranName := ""
	if iranNode != nil {
		id := iranNode.ID
		iranIDPtr = &id
		iranName = iranNode.Name
		iranPort := primaryPort
		usedIran, _ := s.store.UsedPortsOnNode(ctx, iranNode.ID)
		if usedIran[iranPort] {
			cands := generateCandidatePorts(usedIran, 2)
			iranPort = cands[0]
		}
		tp, _ := s.pickFreeTransportPort(ctx, iranNode.ID, foreignNode.ID, iranPort)
		recTunnel = &autoConfigRecommendedTunnel{
			Name:          fmt.Sprintf("%s-to-%s", iranNode.Name, foreignNode.Name),
			IranNodeID:    iranNode.ID,
			IranNodeName:  iranNode.Name,
			Mode:          tunnelMode,
			ListenPort:    iranPort,
			TargetPort:    primaryPort,
			TransportPort: tp,
			MTU:           optimalMTU,
			KeepaliveSec:  25,
			MuxConns:      4,
			ObfsTLS:       tunnelMode == "tcp_mux",
			MeasuredRTTMs: iranNetRes.PeerRTTMs,
		}
		explanations["tunnel"] = fmt.Sprintf("Recommended %s tunnel from %s to %s with MTU %d and automatic Managed Host creation.", tunnelMode, iranNode.Name, foreignNode.Name, optimalMTU)
	}
	if profile == "vless_reality" || profile == "hybrid_wg_reality" {
		explanations["reality"] = fmt.Sprintf("Selected %s as TLS 1.3 + HTTP/2 Reality camouflage target (ping %dms).", realitySNI, realityRTT)
	}

	return &autoConfigPlan{
		DesiredProfile:      profile,
		ForeignNodeID:       foreignNode.ID,
		ForeignNodeName:     foreignNode.Name,
		ForeignNodeHost:     foreignNode.Host,
		IranNodeID:          iranIDPtr,
		IranNodeName:        iranName,
		OptimalMTU:          optimalMTU,
		FastestDNS:          fastestDNS,
		DNSProbes:           netRes.DNSResults,
		ProbeSource:         probeSource,
		RecommendedInbounds: inbounds,
		RecommendedTunnel:   recTunnel,
		Explanations:        explanations,
	}, nil
}

func normalizeAutoConfigProfile(raw string) string {
	switch strings.TrimSpace(strings.ToLower(raw)) {
	case "kernel_wireguard", "amneziawg", "vless_reality", "hybrid_wg_reality":
		return strings.TrimSpace(strings.ToLower(raw))
	default:
		return ""
	}
}

func computeOptimalMTU(profile, tunnelMode string) int {
	if tunnelMode == "tcp_mux" || tunnelMode == "faketcp" {
		return 1280
	}
	if tunnelMode == "udp_direct" || tunnelMode == "udp_reverse" {
		return 1340
	}
	switch profile {
	case "amneziawg", "hybrid_wg_reality":
		return 1380
	default:
		return 1420
	}
}

func generateCandidatePorts(used map[int]bool, count int) []int {
	out := make([]int, 0, count)
	seen := make(map[int]bool)
	for attempts := 0; attempts < 200 && len(out) < count; attempts++ {
		n, err := rand.Int(rand.Reader, big.NewInt(35000))
		if err != nil {
			continue
		}
		p := int(n.Int64()) + 15000
		if used[p] || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	for p := 51820; len(out) < count && p < 60000; p++ {
		if !used[p] && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func buildAutoInboundSettings(rec autoConfigRecommendedInbound, mtu int, dns string) (map[string]any, error) {
	switch rec.Protocol {
	case "wireguard":
		priv, pub, err := generateX25519Keypair()
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"interface_name": fmt.Sprintf("wg%d", rec.ListenPort%900+10),
			"subnet_cidr":    fmt.Sprintf("10.%d.0.1/24", (rec.ListenPort%200)+20),
			"private_key":    priv,
			"public_key":     pub,
			"mtu":            mtu,
			"dns":            dns,
		}, nil
	case "amneziawg":
		priv, pub, err := generateX25519Keypair()
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"interface_name": fmt.Sprintf("awg%d", rec.ListenPort%900+10),
			"subnet_cidr":    fmt.Sprintf("10.%d.0.1/24", (rec.ListenPort%200)+20),
			"private_key":    priv,
			"public_key":     pub,
			"mtu":            mtu,
			"dns":            dns,
			"amnezia": map[string]any{
				"enabled": true,
				"jc":      4,
				"jmin":    40,
				"jmax":    70,
				"s1":      32,
				"s2":      64,
				"h1":      100101,
				"h2":      200202,
				"h3":      300303,
				"h4":      400404,
			},
		}, nil
	case "vless":
		priv, pub, err := generateRawX25519Keypair()
		if err != nil {
			return nil, err
		}
		sidBytes := make([]byte, 4)
		_, _ = rand.Read(sidBytes)
		sni := rec.RealitySNI
		if sni == "" {
			sni = "www.microsoft.com"
		}
		return map[string]any{
			"network":  "raw",
			"security": "reality",
			"flow":     "xtls-rprx-vision",
			"reality": map[string]any{
				"dest":        sni + ":443",
				"serverNames": []string{sni},
				"privateKey":  priv,
				"publicKey":   pub,
				"shortIds":    []string{hex.EncodeToString(sidBytes)},
				"fingerprint": "chrome",
			},
		}, nil
	default:
		return map[string]any{}, nil
	}
}

func generateX25519Keypair() (string, string, error) {
	priv := make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		return "", "", err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv), base64.StdEncoding.EncodeToString(pub), nil
}

func generateRawX25519Keypair() (string, string, error) {
	priv := make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		return "", "", err
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(priv), base64.RawURLEncoding.EncodeToString(pub), nil
}

func (s *Server) uniqueAutoTag(ctx context.Context, nodeID int64, base string) string {
	existing, err := s.store.ListInbounds(ctx, nodeID)
	if err != nil {
		return base
	}
	taken := make(map[string]bool, len(existing))
	for _, inb := range existing {
		taken[inb.Tag] = true
	}
	if !taken[base] {
		return base
	}
	for i := 2; i < 100; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !taken[cand] {
			return cand
		}
	}
	return fmt.Sprintf("%s-%d", base, 999)
}

func (s *Server) uniqueAutoTunnelName(ctx context.Context, base string) string {
	existing, err := s.store.ListTunnels(ctx, 0)
	if err != nil {
		return base
	}
	taken := make(map[string]bool, len(existing))
	for _, t := range existing {
		taken[t.Name] = true
	}
	if !taken[base] {
		return base
	}
	for i := 2; i < 100; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !taken[cand] {
			return cand
		}
	}
	return fmt.Sprintf("%s-%d", base, 999)
}
