package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/curve25519"

	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/middleware"
	"mixgate/internal/models"
	"mixgate/internal/netprobe"
	"mixgate/internal/nodeagent/classicvpn"
	"mixgate/internal/nodeagent/mtproto"
	"mixgate/internal/nodeagent/wg"
	"mixgate/internal/nodeagent/xray"
)

type inboundPayload struct {
	NodeID              int64           `json:"node_id"`
	Tag                 string          `json:"tag"`
	Remark              *string         `json:"remark"`
	Protocol            string          `json:"protocol"`
	ListenPort          int             `json:"listen_port"`
	SettingsJSON        json.RawMessage `json:"settings"`
	AcceptProxyProtocol *bool           `json:"accept_proxy_protocol"`
	TotalBytes          *int64          `json:"total_bytes"`
	ExpiryTime          *int64          `json:"expiry_time"`
	TrafficReset        *string         `json:"traffic_reset"`
	Enabled             *bool           `json:"enabled"`
}

type keygenRequest struct {
	Type        string `json:"type"`
	DecoyDomain string `json:"decoy_domain"`
	BareSecret  string `json:"bare_secret"`
}

type flexInt64 int64

func (f *flexInt64) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" || s == `""` {
		*f = 0
		return nil
	}
	if strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) {
		unquoted, err := strconv.Unquote(s)
		if err != nil {
			return err
		}
		if strings.TrimSpace(unquoted) == "" {
			*f = 0
			return nil
		}
		v, err := strconv.ParseInt(strings.TrimSpace(unquoted), 10, 64)
		if err != nil {
			return err
		}
		*f = flexInt64(v)
		return nil
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return err
	}
	*f = flexInt64(v)
	return nil
}

type probeRealityRequest struct {
	NodeID    flexInt64 `json:"node_id"`
	Targets   []string  `json:"targets"`
	Xver      int       `json:"xver"`
	TimeoutMs int       `json:"timeout_ms"`
}

func (s *Server) handleListInbounds(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var nodeID int64
	if raw := r.URL.Query().Get("node_id"); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil && parsed > 0 {
			nodeID = parsed
		}
	}

	list, err := s.store.ListInbounds(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load inbounds")
		return
	}

	if admin.Role != models.RoleSuperAdmin {
		list = filterInboundsForReseller(admin, list)
	}
	writeJSON(w, http.StatusOK, map[string]any{"inbounds": list})
}

func (s *Server) handleCreateInbound(w http.ResponseWriter, r *http.Request) {
	var req inboundPayload
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid inbound payload")
		return
	}

	req.Tag = strings.TrimSpace(req.Tag)
	req.Protocol = strings.TrimSpace(strings.ToLower(req.Protocol))
	if req.NodeID <= 0 || req.Tag == "" {
		writeError(w, http.StatusBadRequest, "node_id and tag are required")
		return
	}
	if req.ListenPort < 1 || req.ListenPort > 65535 {
		writeError(w, http.StatusBadRequest, "listen_port must be between 1 and 65535")
		return
	}

	node, err := s.store.GetNodeByID(r.Context(), req.NodeID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "target node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to verify target node")
		return
	}
	if node.NodeRole == models.NodeRoleMixel {
		writeError(w, http.StatusBadRequest, "iran tunnel relay (mixel) servers cannot host VPN inbounds")
		return
	}

	engine, err := database.EngineForProtocol(req.Protocol)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	conflict, err := s.store.CheckPortConflict(r.Context(), req.NodeID, req.ListenPort, 0)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check port conflict")
		return
	}
	if conflict {
		writeError(w, http.StatusConflict, "listen_port is already in use on this node")
		return
	}

	normalizedSettings, err := normalizeAndValidateInboundSettings(req.Protocol, req.SettingsJSON)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	acceptProxy := false
	if req.AcceptProxyProtocol != nil {
		acceptProxy = *req.AcceptProxyProtocol
	}
	remark := ""
	if req.Remark != nil {
		remark = strings.TrimSpace(*req.Remark)
	}
	var totalBytes int64
	if req.TotalBytes != nil && *req.TotalBytes > 0 {
		totalBytes = *req.TotalBytes
	}
	var expiryTime int64
	if req.ExpiryTime != nil && *req.ExpiryTime > 0 {
		expiryTime = *req.ExpiryTime
	}
	trafficReset := "never"
	if req.TrafficReset != nil {
		trafficReset = database.NormalizeInboundTrafficReset(*req.TrafficReset)
	}

	inb := &models.Inbound{
		NodeID:              req.NodeID,
		Tag:                 req.Tag,
		Remark:              remark,
		Protocol:            req.Protocol,
		Engine:              engine,
		ListenPort:          req.ListenPort,
		SettingsJSON:        normalizedSettings,
		AcceptProxyProtocol: acceptProxy,
		TotalBytes:          totalBytes,
		ExpiryTime:          expiryTime,
		TrafficReset:        trafficReset,
		Enabled:             enabled,
	}
	id, err := s.store.CreateInbound(r.Context(), inb)
	if err != nil {
		writeError(w, http.StatusConflict, "failed to create inbound: "+err.Error())
		return
	}

	created, err := s.store.GetInboundByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load created inbound")
		return
	}
	if s.hub != nil {
		_ = s.hub.PushSyncState(r.Context(), created.NodeID)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"inbound": created})
}

func (s *Server) handleUpdateInbound(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid inbound id")
		return
	}

	existing, err := s.store.GetInboundByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "inbound not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load inbound")
		return
	}

	oldSnapshot := *existing

	var req inboundPayload
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid inbound payload")
		return
	}

	if strings.TrimSpace(req.Tag) != "" {
		existing.Tag = strings.TrimSpace(req.Tag)
	}
	if strings.TrimSpace(req.Protocol) != "" {
		proto := strings.TrimSpace(strings.ToLower(req.Protocol))
		engine, engErr := database.EngineForProtocol(proto)
		if engErr != nil {
			writeError(w, http.StatusBadRequest, engErr.Error())
			return
		}
		existing.Protocol = proto
		existing.Engine = engine
	}
	if req.ListenPort > 0 {
		if req.ListenPort > 65535 {
			writeError(w, http.StatusBadRequest, "invalid listen_port")
			return
		}
		conflict, cErr := s.store.CheckPortConflict(r.Context(), existing.NodeID, req.ListenPort, existing.ID)
		if cErr != nil {
			writeError(w, http.StatusInternalServerError, "failed to check port conflict")
			return
		}
		if conflict {
			writeError(w, http.StatusConflict, "listen_port is already in use on this node")
			return
		}
		existing.ListenPort = req.ListenPort
	}
	if len(req.SettingsJSON) > 0 {
		normalizedSettings, valErr := normalizeAndValidateInboundSettings(existing.Protocol, req.SettingsJSON)
		if valErr != nil {
			writeError(w, http.StatusBadRequest, valErr.Error())
			return
		}
		existing.SettingsJSON = normalizedSettings
	}
	if req.AcceptProxyProtocol != nil {
		existing.AcceptProxyProtocol = *req.AcceptProxyProtocol
	}
	if req.Remark != nil {
		existing.Remark = strings.TrimSpace(*req.Remark)
	}
	if req.TotalBytes != nil {
		if *req.TotalBytes < 0 {
			existing.TotalBytes = 0
		} else {
			existing.TotalBytes = *req.TotalBytes
		}
	}
	if req.ExpiryTime != nil {
		if *req.ExpiryTime < 0 {
			existing.ExpiryTime = 0
		} else {
			existing.ExpiryTime = *req.ExpiryTime
		}
	}
	if req.TrafficReset != nil {
		existing.TrafficReset = database.NormalizeInboundTrafficReset(*req.TrafficReset)
	}
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}

	if err := s.store.UpdateInbound(r.Context(), existing); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update inbound")
		return
	}
	updated, err := s.store.GetInboundByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reload inbound")
		return
	}

	affectedTunnelNodes := s.cascadeInboundUpdate(r.Context(), &oldSnapshot, updated)

	if s.hub != nil {
		_ = s.hub.PushSyncState(r.Context(), updated.NodeID)
		if len(affectedTunnelNodes) > 0 {
			s.pushTunnelSync(r.Context(), affectedTunnelNodes...)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"inbound": updated})
}

func (s *Server) handleResetInboundTraffic(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid inbound id")
		return
	}
	if err := s.store.ResetInboundTraffic(r.Context(), id); err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "inbound not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to reset inbound traffic")
		return
	}
	updated, err := s.store.GetInboundByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reload inbound")
		return
	}
	if s.hub != nil {
		_ = s.hub.PushSyncState(r.Context(), updated.NodeID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"inbound": updated})
}

func (s *Server) cascadeInboundUpdate(ctx context.Context, oldInb, updated *models.Inbound) []int64 {
	if oldInb == nil || updated == nil {
		return nil
	}

	s.cascadeInboundClients(ctx, updated)

	if oldInb.ListenPort != updated.ListenPort {
		if hosts, err := s.store.ListInboundHosts(ctx, updated.ID); err == nil {
			for i := range hosts {
				h := hosts[i]
				if h.Port == oldInb.ListenPort || h.Port == 0 {
					h.Port = updated.ListenPort
					_ = s.store.UpdateInboundHost(ctx, &h)
				}
			}
		}
	}

	tunnelNodesSet := make(map[int64]bool)
	if tunnels, err := s.store.ListTunnelsByInbound(ctx, updated.ID); err == nil {
		newTargetHost := resolveInboundTargetHost(updated.SettingsJSON)
		newCarryUDP := isUDPInboundProto(updated.Protocol)
		oldCarryUDP := isUDPInboundProto(oldInb.Protocol)
		for i := range tunnels {
			t := tunnels[i]
			changed := false
			if oldInb.ListenPort != updated.ListenPort && t.TargetPort == oldInb.ListenPort {
				t.TargetPort = updated.ListenPort
				changed = true
			}
			if oldCarryUDP != newCarryUDP {
				t.Config.CarryUDP = newCarryUDP
				if t.Config.CarryTCP && t.Config.CarryUDP {
					t.Protocol = "both"
				} else if t.Config.CarryUDP {
					t.Protocol = "udp"
				} else {
					t.Protocol = "tcp"
				}
				changed = true
			}
			if newTargetHost != "" && t.Config.TargetHost != newTargetHost {
				t.Config.TargetHost = newTargetHost
				changed = true
			}
			if changed {
				t.PSK = ""
				_, _ = s.store.UpdateTunnel(ctx, &t)
			}
			tunnelNodesSet[t.IranNodeID] = true
			tunnelNodesSet[t.ForeignNodeID] = true
		}
	}

	nodes := make([]int64, 0, len(tunnelNodesSet))
	for nid := range tunnelNodesSet {
		if nid > 0 {
			nodes = append(nodes, nid)
		}
	}
	return nodes
}

func (s *Server) cascadeInboundClients(ctx context.Context, updated *models.Inbound) {
	attached, err := s.store.ListClientInboundsByInbound(ctx, updated.ID)
	if err != nil || len(attached) == 0 {
		return
	}

	var wgSettings wg.InboundSettings
	var wgNet *net.IPNet
	var wgUsedIPs map[string]bool
	if updated.Protocol == "wireguard" || updated.Protocol == "amneziawg" {
		_ = json.Unmarshal([]byte(updated.SettingsJSON), &wgSettings)
		if wgSettings.AddressCIDR == "" {
			wgSettings.AddressCIDR = "10.66.66.1/24"
		}
		_, parsedNet, _ := net.ParseCIDR(wgSettings.AddressCIDR)
		wgNet = parsedNet
		wgUsedIPs = make(map[string]bool)
		for _, ci := range attached {
			var cc wg.ClientConfig
			if json.Unmarshal([]byte(ci.ConfigJSON), &cc) == nil {
				if cc.AssignedIP != "" && ipInCIDR(cc.AssignedIP, wgNet) {
					wgUsedIPs[cc.AssignedIP] = true
				}
				for _, p := range cc.Peers {
					if p.AssignedIP != "" && ipInCIDR(p.AssignedIP, wgNet) {
						wgUsedIPs[p.AssignedIP] = true
					}
				}
			}
		}
	}

	var xraySettings xray.InboundSettings
	if updated.Engine == "xray" {
		xraySettings, _ = xray.ParseInboundSettings([]byte(updated.SettingsJSON))
	}

	var mtSettings mtproto.InboundSettings
	if updated.Protocol == "mtproto" {
		_ = json.Unmarshal([]byte(updated.SettingsJSON), &mtSettings)
	}

	for _, ci := range attached {
		newCfgJSON := ci.ConfigJSON
		newFlow := ci.Flow
		changed := false

		switch updated.Protocol {
		case "vless":
			var cc xray.ClientConfig
			_ = json.Unmarshal([]byte(ci.ConfigJSON), &cc)
			if strings.TrimSpace(cc.UUID) == "" {
				cc.UUID = uuid.NewString()
				changed = true
			}
			effFlow := xray.EffectiveFlowWithSecurity("vless", xraySettings.Stream.Network, xraySettings.Stream.Security, xraySettings.Flow)
			if cc.Flow != effFlow || ci.Flow != effFlow {
				cc.Flow = effFlow
				newFlow = effFlow
				changed = true
			}
			if changed {
				if raw, mErr := json.Marshal(cc); mErr == nil {
					newCfgJSON = string(raw)
				}
			}

		case "vmess":
			var cc xray.ClientConfig
			_ = json.Unmarshal([]byte(ci.ConfigJSON), &cc)
			if strings.TrimSpace(cc.UUID) == "" {
				cc.UUID = uuid.NewString()
				changed = true
			}
			if cc.Flow != "" || ci.Flow != "" {
				cc.Flow = ""
				newFlow = ""
				changed = true
			}
			if changed {
				if raw, mErr := json.Marshal(cc); mErr == nil {
					newCfgJSON = string(raw)
				}
			}

		case "trojan", "hysteria2", "shadowsocks":
			var cc xray.ClientConfig
			_ = json.Unmarshal([]byte(ci.ConfigJSON), &cc)
			if strings.TrimSpace(cc.Password) == "" {
				if updated.Protocol == "shadowsocks" && strings.HasPrefix(xraySettings.SSMethod, "2022-blake3-") {
					size := 16
					if strings.Contains(xraySettings.SSMethod, "256") || strings.Contains(xraySettings.SSMethod, "chacha20") {
						size = 32
					}
					buf := make([]byte, size)
					_, _ = rand.Read(buf)
					cc.Password = base64.StdEncoding.EncodeToString(buf)
				} else if pass, pErr := crypto.RandomPassword(20); pErr == nil {
					cc.Password = pass
				}
				changed = true
			}
			if cc.Flow != "" || ci.Flow != "" {
				cc.Flow = ""
				newFlow = ""
				changed = true
			}
			if changed {
				if raw, mErr := json.Marshal(cc); mErr == nil {
					newCfgJSON = string(raw)
				}
			}

		case "wireguard", "amneziawg":
			var cc wg.ClientConfig
			_ = json.Unmarshal([]byte(ci.ConfigJSON), &cc)
			if len(cc.Peers) == 0 && cc.PrivateKey != "" {
				cc.Peers = []wg.PeerKeypair{{
					DeviceName:   "device-1",
					PrivateKey:   cc.PrivateKey,
					PublicKey:    cc.PublicKey,
					PresharedKey: cc.PresharedKey,
					AssignedIP:   cc.AssignedIP,
				}}
				changed = true
			}
			if len(cc.Peers) == 0 {
				priv, pub, psk, gErr := generateWireGuardKeypair()
				if gErr == nil {
					ip := allocateNextIP(wgSettings.AddressCIDR, wgUsedIPs)
					wgUsedIPs[ip] = true
					cc.Peers = []wg.PeerKeypair{{
						DeviceName:   "device-1",
						PrivateKey:   priv,
						PublicKey:    pub,
						PresharedKey: psk,
						AssignedIP:   ip,
					}}
					changed = true
				}
			}
			for idx := range cc.Peers {
				if strings.TrimSpace(cc.Peers[idx].PrivateKey) == "" || strings.TrimSpace(cc.Peers[idx].PublicKey) == "" {
					if priv, pub, psk, gErr := generateWireGuardKeypair(); gErr == nil {
						cc.Peers[idx].PrivateKey = priv
						cc.Peers[idx].PublicKey = pub
						if cc.Peers[idx].PresharedKey == "" {
							cc.Peers[idx].PresharedKey = psk
						}
						changed = true
					}
				}
				if wgNet != nil && !ipInCIDR(cc.Peers[idx].AssignedIP, wgNet) {
					newIP := allocateNextIP(wgSettings.AddressCIDR, wgUsedIPs)
					wgUsedIPs[newIP] = true
					cc.Peers[idx].AssignedIP = newIP
					changed = true
				}
			}
			if len(cc.Peers) > 0 {
				if cc.PrivateKey != cc.Peers[0].PrivateKey || cc.PublicKey != cc.Peers[0].PublicKey || cc.AssignedIP != cc.Peers[0].AssignedIP {
					cc.PrivateKey = cc.Peers[0].PrivateKey
					cc.PublicKey = cc.Peers[0].PublicKey
					cc.PresharedKey = cc.Peers[0].PresharedKey
					cc.AssignedIP = cc.Peers[0].AssignedIP
					changed = true
				}
			}
			if changed {
				if raw, mErr := json.Marshal(cc); mErr == nil {
					newCfgJSON = string(raw)
				}
			}

		case "mtproto":
			var cc mtproto.ClientConfig
			_ = json.Unmarshal([]byte(ci.ConfigJSON), &cc)
			if cc.Secret != mtSettings.Secret || cc.BareSecret != mtSettings.BareSecret || cc.AdTag != mtSettings.AdTag {
				cc.Secret = mtSettings.Secret
				cc.BareSecret = mtSettings.BareSecret
				cc.AdTag = mtSettings.AdTag
				if raw, mErr := json.Marshal(cc); mErr == nil {
					newCfgJSON = string(raw)
					changed = true
				}
			}

		case "socks5", "http", "l2tp_ipsec", "ikev2", "openvpn":
			var cc classicvpn.ClientConfig
			_ = json.Unmarshal([]byte(ci.ConfigJSON), &cc)
			if strings.TrimSpace(cc.Username) == "" || strings.TrimSpace(cc.Password) == "" {
				if cl, cErr := s.store.GetClientByID(ctx, ci.ClientID); cErr == nil && cl != nil {
					if cc.Username == "" {
						cc.Username = sanitizeFilename(strings.ToLower(cl.EmailOrName))
					}
				}
				if cc.Password == "" {
					if pass, pErr := crypto.RandomPassword(16); pErr == nil {
						cc.Password = pass
					}
				}
				if raw, mErr := json.Marshal(cc); mErr == nil {
					newCfgJSON = string(raw)
					changed = true
				}
			}
		}

		if !changed {
			continue
		}

		_, _ = s.store.UpsertClientInbound(ctx, &models.ClientInbound{
			ClientID:   ci.ClientID,
			InboundID:  updated.ID,
			Flow:       newFlow,
			ConfigJSON: newCfgJSON,
			Enabled:    ci.Enabled,
		})
		if cl, cErr := s.store.GetClientByID(ctx, ci.ClientID); cErr == nil && cl != nil && cl.InboundID == updated.ID {
			cl.ConfigJSON = newCfgJSON
			_ = s.store.UpdateClient(ctx, cl)
		}
	}
}

func ipInCIDR(rawAddr string, subnet *net.IPNet) bool {
	if subnet == nil {
		return true
	}
	trimmed := strings.TrimSpace(rawAddr)
	if trimmed == "" {
		return false
	}
	host := trimmed
	if ipOnly, _, ok := strings.Cut(trimmed, "/"); ok {
		host = ipOnly
	}
	parsed := net.ParseIP(strings.TrimSpace(host))
	if parsed == nil {
		return false
	}
	return subnet.Contains(parsed)
}

func (s *Server) handleDeleteInbound(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid inbound id")
		return
	}
	existing, err := s.store.GetInboundByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "inbound not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load inbound")
		return
	}
	if err := s.store.DeleteInbound(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete inbound")
		return
	}
	if s.hub != nil {
		_ = s.hub.PushSyncState(r.Context(), existing.NodeID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

func (s *Server) handleKeygen(w http.ResponseWriter, r *http.Request) {
	var req keygenRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid keygen request")
		return
	}

	switch strings.ToLower(strings.TrimSpace(req.Type)) {
	case "wireguard", "amneziawg":
		priv, pub, psk, err := generateWireGuardKeypair()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to generate wireguard keys")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"private_key":   priv,
			"public_key":    pub,
			"preshared_key": psk,
		})
	case "reality":
		priv, pub, shortID, err := generateRealityKeypair()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to generate reality keys")
			return
		}
		sid2 := make([]byte, 4)
		_, _ = rand.Read(sid2)
		writeJSON(w, http.StatusOK, map[string]any{
			"private_key": priv,
			"public_key":  pub,
			"short_id":    shortID,
			"short_ids":   []string{shortID, hex.EncodeToString(sid2)},
		})
	case "ss2022_16":
		buf := make([]byte, 16)
		_, _ = rand.Read(buf)
		writeJSON(w, http.StatusOK, map[string]any{
			"password": base64.StdEncoding.EncodeToString(buf),
		})
	case "ss2022_32":
		buf := make([]byte, 32)
		_, _ = rand.Read(buf)
		writeJSON(w, http.StatusOK, map[string]any{
			"password": base64.StdEncoding.EncodeToString(buf),
		})
	case "uuid":
		writeJSON(w, http.StatusOK, map[string]any{
			"uuid": uuid.NewString(),
		})
	case "password", "psk":
		pass, err := crypto.RandomPassword(24)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to generate password")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"password": pass,
		})
	case "mtproto":
		domain := strings.TrimSpace(req.DecoyDomain)
		if domain == "" {
			domain = "www.google.com"
		}
		bare := strings.TrimSpace(req.BareSecret)
		var full string
		var err error
		if bare != "" {
			full, err = mtproto.BuildFakeTLSSecret(bare, domain)
		} else {
			bare, full, err = mtproto.GenerateFakeTLSSecretPair(domain)
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"bare_secret":     bare,
			"full_secret":     full,
			"secret":          full,
			"fake_tls_domain": domain,
		})
	case "openvpn_tlscrypt":
		keyText, err := classicvpn.GenerateTLSCryptKey()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to generate tls-crypt key")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"tls_crypt_key": keyText,
		})
	case "random_port":
		n, err := rand.Int(rand.Reader, big.NewInt(50000))
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to generate random port")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"port": strconv.Itoa(int(n.Int64()) + 10000),
		})
	default:
		writeError(w, http.StatusBadRequest, "unsupported keygen type")
	}
}

func (s *Server) handleProbeReality(w http.ResponseWriter, r *http.Request) {
	var req probeRealityRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid probe-reality payload")
		return
	}
	if req.Xver < 0 || req.Xver > 2 {
		writeError(w, http.StatusBadRequest, "xver must be 0, 1, or 2")
		return
	}
	timeoutMs := req.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = 3000
	}
	if timeoutMs < 500 {
		timeoutMs = 500
	}
	if timeoutMs > 10000 {
		timeoutMs = 10000
	}

	nodeID := int64(req.NodeID)
	if nodeID > 0 && s.hub != nil && s.hub.IsNodeConnected(nodeID) {
		results, err := s.hub.ProbeRealityOnNode(r.Context(), nodeID, req.Targets, req.Xver, timeoutMs)
		if err == nil {
			nodeName := ""
			if node, nErr := s.store.GetNodeByID(r.Context(), nodeID); nErr == nil && node != nil {
				nodeName = node.Name
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"results":          results,
				"source":           "node",
				"source_node_id":   nodeID,
				"source_node_name": nodeName,
			})
			return
		}
	}

	results := netprobe.ProbeRealityTargets(r.Context(), req.Targets, netprobe.ProbeOptions{
		Xver:    req.Xver,
		Timeout: time.Duration(timeoutMs) * time.Millisecond,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"results": results,
		"source":  "master",
	})
}

func normalizeAndValidateInboundSettings(protocol string, raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		return "{}", nil
	}
	switch protocol {
	case "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "socks5", "http", "dokodemo":
		settings, err := xray.ParseInboundSettings(raw)
		if err != nil {
			return "", errors.New("invalid xray settings json")
		}
		if xray.NormalizeSecurity(settings.Stream.Security) == "reality" {
			if strings.TrimSpace(settings.Stream.Reality.PrivateKey) == "" {
				priv, pub, sid, genErr := generateRealityKeypair()
				if genErr == nil {
					settings.Stream.Reality.PrivateKey = priv
					settings.Stream.Reality.PublicKey = pub
					if len(settings.Stream.Reality.ShortIds) == 0 {
						settings.Stream.Reality.ShortIds = []string{sid}
					}
				}
			}
			if strings.TrimSpace(settings.Stream.Reality.Dest) == "" {
				settings.Stream.Reality.Dest = "www.microsoft.com:443"
			}
			if len(settings.Stream.Reality.ShortIds) == 0 {
				_, _, sid, genErr := generateRealityKeypair()
				if genErr == nil {
					settings.Stream.Reality.ShortIds = []string{sid}
				}
			}
		}
		if protocol == "vless" && strings.TrimSpace(settings.Decryption) == "" {
			settings.Decryption = "none"
		}
		if err := xray.ValidateAndNormalizeInbound(protocol, &settings); err != nil {
			return "", err
		}
		out, err := json.Marshal(settings)
		return string(out), err
	case "wireguard", "amneziawg":
		var settings wg.InboundSettings
		if err := json.Unmarshal(raw, &settings); err != nil {
			return "", errors.New("invalid wireguard settings json")
		}
		if settings.AddressCIDR == "" {
			var legacyWG struct {
				SubnetCIDR string `json:"subnet_cidr"`
			}
			if _ = json.Unmarshal(raw, &legacyWG); legacyWG.SubnetCIDR != "" {
				settings.AddressCIDR = legacyWG.SubnetCIDR
			} else {
				settings.AddressCIDR = "10.66.66.1/24"
			}
		}
		if protocol == "amneziawg" {
			if err := wg.ValidateAmneziaParams(settings.Amnezia); err != nil {
				return "", err
			}
		}
		if settings.PublicKey == "" {
			priv, pub, _, genErr := generateWireGuardKeypair()
			if genErr == nil {
				settings.PrivateKey = priv
				settings.PublicKey = pub
			}
		}
		out, err := json.Marshal(settings)
		return string(out), err
	case "mtproto":
		var settings mtproto.InboundSettings
		if err := json.Unmarshal(raw, &settings); err != nil {
			return "", errors.New("invalid mtproto settings json")
		}
		if err := mtproto.ValidateAdTag(settings.AdTag); err != nil {
			return "", err
		}
		if settings.FakeTLSDomain == "" && settings.DecoyDomain != "" {
			settings.FakeTLSDomain = settings.DecoyDomain
		}
		if settings.FakeTLSDomain == "" {
			settings.FakeTLSDomain = "www.google.com"
		}
		if settings.BareSecret == "" && settings.Secret != "" {
			settings.BareSecret = mtproto.ExtractBareSecret(settings.Secret)
		}
		if settings.BareSecret != "" {
			full, err := mtproto.BuildFakeTLSSecret(settings.BareSecret, settings.FakeTLSDomain)
			if err != nil {
				return "", err
			}
			settings.Secret = full
		}
		out, err := json.Marshal(settings)
		return string(out), err
	default:
		return string(raw), nil
	}
}

func generateWireGuardKeypair() (privB64, pubB64, pskB64 string, err error) {
	var priv [32]byte
	if _, err = rand.Read(priv[:]); err != nil {
		return "", "", "", err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	var pub [32]byte
	curve25519.ScalarBaseMult(&pub, &priv)

	var psk [32]byte
	if _, err = rand.Read(psk[:]); err != nil {
		return "", "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv[:]),
		base64.StdEncoding.EncodeToString(pub[:]),
		base64.StdEncoding.EncodeToString(psk[:]), nil
}

func generateRealityKeypair() (privRawURL, pubRawURL, shortID string, err error) {
	var priv [32]byte
	if _, err = rand.Read(priv[:]); err != nil {
		return "", "", "", err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	var pub [32]byte
	curve25519.ScalarBaseMult(&pub, &priv)

	sid := make([]byte, 8)
	if _, err = rand.Read(sid); err != nil {
		return "", "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(priv[:]),
		base64.RawURLEncoding.EncodeToString(pub[:]),
		hex.EncodeToString(sid), nil
}

func filterInboundsForReseller(admin *models.Admin, list []models.Inbound) []models.Inbound {
	allowedNodes := make(map[int64]bool, len(admin.Permissions.AllowedNodes))
	for _, id := range admin.Permissions.AllowedNodes {
		allowedNodes[id] = true
	}
	allowedInbounds := make(map[int64]bool, len(admin.Permissions.AllowedInbounds))
	for _, id := range admin.Permissions.AllowedInbounds {
		allowedInbounds[id] = true
	}

	out := make([]models.Inbound, 0, len(list))
	for _, inb := range list {
		if len(allowedInbounds) > 0 && !allowedInbounds[inb.ID] {
			continue
		}
		if len(allowedNodes) > 0 && !allowedNodes[inb.NodeID] {
			continue
		}
		out = append(out, inb)
	}
	return out
}
