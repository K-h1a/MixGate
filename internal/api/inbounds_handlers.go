package api

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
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
	NodeID       int64           `json:"node_id"`
	Tag          string          `json:"tag"`
	Protocol     string          `json:"protocol"`
	ListenPort   int             `json:"listen_port"`
	SettingsJSON json.RawMessage `json:"settings"`
	Enabled      *bool           `json:"enabled"`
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

	inb := &models.Inbound{
		NodeID:       req.NodeID,
		Tag:          req.Tag,
		Protocol:     req.Protocol,
		Engine:       engine,
		ListenPort:   req.ListenPort,
		SettingsJSON: normalizedSettings,
		Enabled:      enabled,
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
	if s.hub != nil {
		_ = s.hub.PushSyncState(r.Context(), updated.NodeID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"inbound": updated})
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
