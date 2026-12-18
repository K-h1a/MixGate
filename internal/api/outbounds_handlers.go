package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"

	"mixgate/internal/database"
	"mixgate/internal/middleware"
	"mixgate/internal/models"
	"mixgate/internal/netprobe"
)

const (
	defaultWARPPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
	defaultWARPEndpoint  = "engage.cloudflareclient.com:2408"
)

type WireGuardOutboundSettings struct {
	SecretKey      string   `json:"secretKey"`
	PublicKey      string   `json:"publicKey"`
	PresharedKey   string   `json:"presharedKey,omitempty"`
	Endpoint       string   `json:"endpoint"`
	LocalAddresses []string `json:"localAddresses"`
	MTU            int      `json:"mtu"`
	Reserved       []int    `json:"reserved,omitempty"`
	Workers        int      `json:"workers,omitempty"`
}

type WARPOutboundSettings struct {
	SecretKey      string   `json:"secretKey"`
	PublicKey      string   `json:"publicKey"`
	Endpoint       string   `json:"endpoint"`
	LocalAddresses []string `json:"localAddresses"`
	Reserved       []int    `json:"reserved"`
	MTU            int      `json:"mtu"`
	LicenseKey     string   `json:"licenseKey,omitempty"`
}

type VLESSOutboundSettings struct {
	Address       string   `json:"address"`
	Port          int      `json:"port"`
	UUID          string   `json:"uuid"`
	Flow          string   `json:"flow,omitempty"`
	Encryption    string   `json:"encryption"`
	Transport     string   `json:"transport"`
	Path          string   `json:"path,omitempty"`
	Host          string   `json:"host,omitempty"`
	ServiceName   string   `json:"serviceName,omitempty"`
	Mode          string   `json:"mode,omitempty"`
	Security      string   `json:"security"`
	SNI           string   `json:"sni,omitempty"`
	Fingerprint   string   `json:"fingerprint,omitempty"`
	ALPN          []string `json:"alpn,omitempty"`
	PublicKey     string   `json:"publicKey,omitempty"`
	ShortID       string   `json:"shortId,omitempty"`
	SpiderX       string   `json:"spiderX,omitempty"`
	AllowInsecure bool     `json:"allowInsecure,omitempty"`
}

type VMessOutboundSettings struct {
	Address       string   `json:"address"`
	Port          int      `json:"port"`
	UUID          string   `json:"uuid"`
	AlterID       int      `json:"alterId"`
	Security      string   `json:"security"`
	Transport     string   `json:"transport"`
	Path          string   `json:"path,omitempty"`
	Host          string   `json:"host,omitempty"`
	ServiceName   string   `json:"serviceName,omitempty"`
	TLS           bool     `json:"tls"`
	SNI           string   `json:"sni,omitempty"`
	ALPN          []string `json:"alpn,omitempty"`
	Fingerprint   string   `json:"fingerprint,omitempty"`
	AllowInsecure bool     `json:"allowInsecure,omitempty"`
}

type outboundPayload struct {
	NodeID       flexInt64       `json:"node_id"`
	Tag          string          `json:"tag"`
	Protocol     string          `json:"protocol"`
	SettingsJSON json.RawMessage `json:"settings"`
	Enabled      *bool           `json:"enabled"`
}

type parseOutboundURIRequest struct {
	Raw string `json:"raw"`
}

type ParsedOutboundResult struct {
	Protocol string `json:"protocol"`
	Tag      string `json:"tag"`
	Settings any    `json:"settings"`
}

type warpRegisterRequest struct {
	LicenseKey string `json:"licenseKey,omitempty"`
}

func (s *Server) handleListOutbounds(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var nodeID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("node_id")); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil && parsed > 0 {
			nodeID = parsed
		}
	}
	protocol := strings.TrimSpace(strings.ToLower(r.URL.Query().Get("protocol")))

	list, err := s.store.ListOutbounds(r.Context(), nodeID, protocol)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load outbounds")
		return
	}
	if admin.Role != models.RoleSuperAdmin {
		list = filterOutboundsForReseller(admin, list)
	}
	writeJSON(w, http.StatusOK, map[string]any{"outbounds": list})
}

func (s *Server) handleCreateOutbound(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var req outboundPayload
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid outbound payload")
		return
	}

	nodeID := int64(req.NodeID)
	tag := strings.TrimSpace(req.Tag)
	protocol := strings.TrimSpace(strings.ToLower(req.Protocol))
	if nodeID <= 0 || tag == "" {
		writeError(w, http.StatusBadRequest, "node_id and tag are required")
		return
	}

	node, err := s.store.GetNodeByID(r.Context(), nodeID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "target node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to verify target node")
		return
	}
	if node.NodeRole == models.NodeRoleMixel {
		writeError(w, http.StatusBadRequest, "iran tunnel relay (mixel) servers cannot host outbounds")
		return
	}
	if admin.Role != models.RoleSuperAdmin && !resellerCanAccessNode(admin, nodeID) {
		writeError(w, http.StatusForbidden, "permission denied for target node")
		return
	}

	normalizedJSON, err := validateAndNormalizeOutboundSettings(protocol, req.SettingsJSON)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	created, err := s.store.CreateOutbound(r.Context(), &models.Outbound{
		NodeID:       nodeID,
		Tag:          tag,
		Protocol:     protocol,
		SettingsJSON: normalizedJSON,
		Enabled:      enabled,
	})
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, "outbound tag already exists on this node")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create outbound")
		return
	}

	s.pushNodeSync(r.Context(), created.NodeID)
	writeJSON(w, http.StatusCreated, map[string]any{"outbound": created})
}

func (s *Server) handleUpdateOutbound(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid outbound id")
		return
	}

	existing, err := s.store.GetOutboundByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "outbound not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load outbound")
		return
	}

	if admin.Role != models.RoleSuperAdmin && !resellerCanAccessNode(admin, existing.NodeID) {
		writeError(w, http.StatusForbidden, "permission denied for target node")
		return
	}

	var req outboundPayload
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid outbound payload")
		return
	}

	tag := strings.TrimSpace(req.Tag)
	if tag == "" {
		tag = existing.Tag
	}
	protocol := strings.TrimSpace(strings.ToLower(req.Protocol))
	if protocol == "" {
		protocol = existing.Protocol
	}

	settingsRaw := req.SettingsJSON
	if len(bytes.TrimSpace(settingsRaw)) == 0 {
		settingsRaw = json.RawMessage(existing.SettingsJSON)
	}
	normalizedJSON, err := validateAndNormalizeOutboundSettings(protocol, settingsRaw)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	updated, err := s.store.UpdateOutbound(r.Context(), &models.Outbound{
		ID:           existing.ID,
		NodeID:       existing.NodeID,
		Tag:          tag,
		Protocol:     protocol,
		SettingsJSON: normalizedJSON,
		Enabled:      enabled,
	})
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, "outbound tag already exists on this node")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update outbound")
		return
	}

	s.pushNodeSync(r.Context(), updated.NodeID)
	writeJSON(w, http.StatusOK, map[string]any{"outbound": updated})
}

func (s *Server) handleDeleteOutbound(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid outbound id")
		return
	}

	existing, err := s.store.GetOutboundByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "outbound not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load outbound")
		return
	}

	if admin.Role != models.RoleSuperAdmin && !resellerCanAccessNode(admin, existing.NodeID) {
		writeError(w, http.StatusForbidden, "permission denied for target node")
		return
	}

	if err := s.store.DeleteOutbound(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete outbound")
		return
	}

	s.pushNodeSync(r.Context(), existing.NodeID)
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

func (s *Server) handleParseOutboundURI(w http.ResponseWriter, r *http.Request) {
	var req parseOutboundURIRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid parse request")
		return
	}
	parsed, err := ParseOutboundURI(req.Raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, parsed)
}

func (s *Server) handleRegisterWARP(w http.ResponseWriter, r *http.Request) {
	var req warpRegisterRequest
	if r.Body != nil {
		_ = decodeJSON(r, &req)
	}

	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()

	settings, err := registerCloudflareWARP(ctx, strings.TrimSpace(req.LicenseKey))
	if err != nil {
		writeError(w, http.StatusBadGateway, "WARP registration failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": settings})
}

func (s *Server) handleTestOutbound(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid outbound id")
		return
	}

	ob, err := s.store.GetOutboundByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "outbound not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load outbound")
		return
	}

	if admin.Role != models.RoleSuperAdmin && !resellerCanAccessNode(admin, ob.NodeID) {
		writeError(w, http.StatusForbidden, "permission denied for target node")
		return
	}

	endpoint, err := extractOutboundEndpoint(ob.Protocol, ob.SettingsJSON)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	var result netprobe.OutboundProbeResult
	source := "master"
	if s.hub != nil && s.hub.IsNodeConnected(ob.NodeID) {
		res, rpcErr := s.hub.TestOutboundOnNode(r.Context(), ob.NodeID, ob.ID, ob.Protocol, endpoint, 4000)
		if rpcErr == nil {
			result = res
			source = "node"
		} else {
			result = netprobe.ProbeOutboundEndpoint(r.Context(), ob.Protocol, endpoint, 4*time.Second)
		}
	} else {
		result = netprobe.ProbeOutboundEndpoint(r.Context(), ob.Protocol, endpoint, 4*time.Second)
	}

	var pingPtr *int
	if result.Reachable {
		p := result.PingMs
		pingPtr = &p
	}
	_ = s.store.UpdateOutboundPing(r.Context(), ob.ID, pingPtr, time.Now().UTC())
	refreshed, _ := s.store.GetOutboundByID(r.Context(), ob.ID)

	writeJSON(w, http.StatusOK, map[string]any{
		"reachable": result.Reachable,
		"ping_ms":   result.PingMs,
		"error":     result.Error,
		"source":    source,
		"outbound":  refreshed,
	})
}

func validateAndNormalizeOutboundSettings(protocol string, raw json.RawMessage) (string, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return "", errors.New("outbound settings are required")
	}

	switch protocol {
	case "wireguard":
		var cfg WireGuardOutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return "", errors.New("invalid wireguard outbound settings")
		}
		cfg.SecretKey = strings.TrimSpace(cfg.SecretKey)
		cfg.PublicKey = strings.TrimSpace(cfg.PublicKey)
		cfg.PresharedKey = strings.TrimSpace(cfg.PresharedKey)
		cfg.Endpoint = strings.TrimSpace(cfg.Endpoint)
		cfg.LocalAddresses = cleanStringList(cfg.LocalAddresses)
		if cfg.SecretKey == "" || cfg.PublicKey == "" {
			return "", errors.New("wireguard secretKey and publicKey are required")
		}
		if err := validateHostPort(cfg.Endpoint); err != nil {
			return "", fmt.Errorf("wireguard endpoint: %w", err)
		}
		if len(cfg.LocalAddresses) == 0 {
			return "", errors.New("wireguard localAddresses must contain at least one IP/CIDR")
		}
		for _, addr := range cfg.LocalAddresses {
			if err := validateIPOrCIDR(addr); err != nil {
				return "", fmt.Errorf("wireguard localAddress %q: %w", addr, err)
			}
		}
		if cfg.MTU <= 0 {
			cfg.MTU = 1280
		}
		if cfg.MTU < 576 || cfg.MTU > 9000 {
			return "", errors.New("wireguard mtu must be between 576 and 9000")
		}
		if len(cfg.Reserved) > 0 {
			if err := validateReservedBytes(cfg.Reserved); err != nil {
				return "", err
			}
		}
		if cfg.Workers < 0 || cfg.Workers > 64 {
			return "", errors.New("wireguard workers must be between 0 and 64")
		}
		b, err := json.Marshal(cfg)
		return string(b), err

	case "warp":
		var cfg WARPOutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return "", errors.New("invalid warp outbound settings")
		}
		cfg.SecretKey = strings.TrimSpace(cfg.SecretKey)
		cfg.PublicKey = strings.TrimSpace(cfg.PublicKey)
		if cfg.PublicKey == "" {
			cfg.PublicKey = defaultWARPPublicKey
		}
		cfg.Endpoint = strings.TrimSpace(cfg.Endpoint)
		if cfg.Endpoint == "" {
			cfg.Endpoint = defaultWARPEndpoint
		}
		cfg.LicenseKey = strings.TrimSpace(cfg.LicenseKey)
		cfg.LocalAddresses = cleanStringList(cfg.LocalAddresses)
		if cfg.SecretKey == "" {
			return "", errors.New("warp secretKey is required")
		}
		if err := validateHostPort(cfg.Endpoint); err != nil {
			return "", fmt.Errorf("warp endpoint: %w", err)
		}
		if len(cfg.LocalAddresses) == 0 {
			cfg.LocalAddresses = []string{"172.16.0.2/32"}
		}
		for _, addr := range cfg.LocalAddresses {
			if err := validateIPOrCIDR(addr); err != nil {
				return "", fmt.Errorf("warp localAddress %q: %w", addr, err)
			}
		}
		if len(cfg.Reserved) == 0 {
			cfg.Reserved = []int{0, 0, 0}
		}
		if err := validateReservedBytes(cfg.Reserved); err != nil {
			return "", err
		}
		if cfg.MTU <= 0 {
			cfg.MTU = 1280
		}
		if cfg.MTU < 576 || cfg.MTU > 9000 {
			return "", errors.New("warp mtu must be between 576 and 9000")
		}
		b, err := json.Marshal(cfg)
		return string(b), err

	case "vless":
		var cfg VLESSOutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return "", errors.New("invalid vless outbound settings")
		}
		cfg.Address = strings.TrimSpace(cfg.Address)
		cfg.UUID = strings.TrimSpace(cfg.UUID)
		cfg.Flow = strings.TrimSpace(cfg.Flow)
		cfg.Encryption = strings.TrimSpace(cfg.Encryption)
		if cfg.Encryption == "" {
			cfg.Encryption = "none"
		}
		cfg.Transport = strings.ToLower(strings.TrimSpace(cfg.Transport))
		if cfg.Transport == "" || cfg.Transport == "tcp" {
			cfg.Transport = "raw"
		}
		switch cfg.Transport {
		case "raw", "xhttp", "ws", "grpc", "httpupgrade":
		default:
			return "", errors.New("vless transport must be raw, xhttp, ws, grpc, or httpupgrade")
		}
		cfg.Security = strings.ToLower(strings.TrimSpace(cfg.Security))
		if cfg.Security == "" {
			cfg.Security = "none"
		}
		switch cfg.Security {
		case "none", "tls", "reality":
		default:
			return "", errors.New("vless security must be none, tls, or reality")
		}
		if cfg.Address == "" {
			return "", errors.New("vless address is required")
		}
		if cfg.Port < 1 || cfg.Port > 65535 {
			return "", errors.New("vless port must be between 1 and 65535")
		}
		if cfg.UUID == "" {
			return "", errors.New("vless uuid is required")
		}
		if cfg.Security == "reality" && strings.TrimSpace(cfg.PublicKey) == "" {
			return "", errors.New("vless reality publicKey is required")
		}
		cfg.Path = strings.TrimSpace(cfg.Path)
		cfg.Host = strings.TrimSpace(cfg.Host)
		cfg.ServiceName = strings.TrimSpace(cfg.ServiceName)
		cfg.Mode = strings.TrimSpace(cfg.Mode)
		cfg.SNI = strings.TrimSpace(cfg.SNI)
		cfg.Fingerprint = strings.TrimSpace(cfg.Fingerprint)
		cfg.ALPN = cleanStringList(cfg.ALPN)
		cfg.PublicKey = strings.TrimSpace(cfg.PublicKey)
		cfg.ShortID = strings.TrimSpace(cfg.ShortID)
		cfg.SpiderX = strings.TrimSpace(cfg.SpiderX)
		b, err := json.Marshal(cfg)
		return string(b), err

	case "vmess":
		var cfg VMessOutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return "", errors.New("invalid vmess outbound settings")
		}
		cfg.Address = strings.TrimSpace(cfg.Address)
		cfg.UUID = strings.TrimSpace(cfg.UUID)
		if cfg.Address == "" {
			return "", errors.New("vmess address is required")
		}
		if cfg.Port < 1 || cfg.Port > 65535 {
			return "", errors.New("vmess port must be between 1 and 65535")
		}
		if cfg.UUID == "" {
			return "", errors.New("vmess uuid is required")
		}
		if cfg.AlterID < 0 || cfg.AlterID > 65535 {
			return "", errors.New("vmess alterId must be between 0 and 65535")
		}
		cfg.Security = strings.ToLower(strings.TrimSpace(cfg.Security))
		if cfg.Security == "" {
			cfg.Security = "auto"
		}
		switch cfg.Security {
		case "auto", "aes-128-gcm", "chacha20-poly1305", "none":
		default:
			return "", errors.New("vmess security must be auto, aes-128-gcm, chacha20-poly1305, or none")
		}
		cfg.Transport = strings.ToLower(strings.TrimSpace(cfg.Transport))
		if cfg.Transport == "" || cfg.Transport == "tcp" {
			cfg.Transport = "raw"
		}
		switch cfg.Transport {
		case "raw", "ws", "grpc", "httpupgrade":
		default:
			return "", errors.New("vmess transport must be raw, ws, grpc, or httpupgrade")
		}
		cfg.Path = strings.TrimSpace(cfg.Path)
		cfg.Host = strings.TrimSpace(cfg.Host)
		cfg.ServiceName = strings.TrimSpace(cfg.ServiceName)
		cfg.SNI = strings.TrimSpace(cfg.SNI)
		cfg.ALPN = cleanStringList(cfg.ALPN)
		cfg.Fingerprint = strings.TrimSpace(cfg.Fingerprint)
		b, err := json.Marshal(cfg)
		return string(b), err

	default:
		return "", errors.New("protocol must be wireguard, warp, vless, or vmess")
	}
}

func validateHostPort(endpoint string) error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(endpoint))
	if err != nil || strings.TrimSpace(host) == "" {
		return errors.New("must be in host:port format")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	return nil
}

func validateReservedBytes(reserved []int) error {
	if len(reserved) != 3 {
		return errors.New("reserved must contain exactly 3 byte integers (0-255)")
	}
	for _, b := range reserved {
		if b < 0 || b > 255 {
			return errors.New("reserved byte values must be between 0 and 255")
		}
	}
	return nil
}

func validateIPOrCIDR(val string) error {
	s := strings.TrimSpace(val)
	if s == "" {
		return errors.New("empty IP/CIDR")
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return nil
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return nil
	}
	return errors.New("invalid IP address or CIDR prefix")
}

func extractOutboundEndpoint(protocol, settingsJSON string) (string, error) {
	switch protocol {
	case "wireguard":
		var cfg WireGuardOutboundSettings
		if err := json.Unmarshal([]byte(settingsJSON), &cfg); err != nil {
			return "", errors.New("invalid wireguard settings")
		}
		return cfg.Endpoint, nil
	case "warp":
		var cfg WARPOutboundSettings
		if err := json.Unmarshal([]byte(settingsJSON), &cfg); err != nil {
			return "", errors.New("invalid warp settings")
		}
		if cfg.Endpoint == "" {
			return defaultWARPEndpoint, nil
		}
		return cfg.Endpoint, nil
	case "vless":
		var cfg VLESSOutboundSettings
		if err := json.Unmarshal([]byte(settingsJSON), &cfg); err != nil {
			return "", errors.New("invalid vless settings")
		}
		return net.JoinHostPort(cfg.Address, strconv.Itoa(cfg.Port)), nil
	case "vmess":
		var cfg VMessOutboundSettings
		if err := json.Unmarshal([]byte(settingsJSON), &cfg); err != nil {
			return "", errors.New("invalid vmess settings")
		}
		return net.JoinHostPort(cfg.Address, strconv.Itoa(cfg.Port)), nil
	default:
		return "", errors.New("unsupported outbound protocol")
	}
}

func ParseOutboundURI(raw string) (*ParsedOutboundResult, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("input is empty")
	}

	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "vless://") {
		return parseVLESSURI(trimmed)
	}
	if strings.HasPrefix(lower, "vmess://") {
		return parseVMessURI(trimmed)
	}
	if strings.Contains(trimmed, "[Interface]") || strings.Contains(trimmed, "[Peer]") {
		return parseWireGuardConf(trimmed)
	}
	return nil, errors.New("unsupported format: provide a vless:// URI, vmess:// URI, or WireGuard .conf")
}

func parseVLESSURI(uriStr string) (*ParsedOutboundResult, error) {
	u, err := url.Parse(uriStr)
	if err != nil {
		return nil, fmt.Errorf("invalid vless URI: %w", err)
	}
	uuidVal := ""
	if u.User != nil {
		uuidVal = u.User.Username()
	}
	if uuidVal == "" {
		return nil, errors.New("vless URI missing UUID")
	}
	host := u.Hostname()
	portStr := u.Port()
	port, err := strconv.Atoi(portStr)
	if err != nil || host == "" || port < 1 || port > 65535 {
		return nil, errors.New("vless URI has invalid host or port")
	}

	q := u.Query()
	transport := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if transport == "" || transport == "tcp" {
		transport = "raw"
	}
	security := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if security == "" {
		security = "none"
	}
	encryption := strings.TrimSpace(q.Get("encryption"))
	if encryption == "" {
		encryption = "none"
	}

	var alpn []string
	if rawALPN := strings.TrimSpace(q.Get("alpn")); rawALPN != "" {
		for _, p := range strings.Split(rawALPN, ",") {
			if c := strings.TrimSpace(p); c != "" {
				alpn = append(alpn, c)
			}
		}
	}

	allowInsecure := q.Get("allowInsecure") == "1" || strings.EqualFold(q.Get("allowInsecure"), "true")

	cfg := VLESSOutboundSettings{
		Address:       host,
		Port:          port,
		UUID:          uuidVal,
		Flow:          strings.TrimSpace(q.Get("flow")),
		Encryption:    encryption,
		Transport:     transport,
		Path:          strings.TrimSpace(q.Get("path")),
		Host:          strings.TrimSpace(q.Get("host")),
		ServiceName:   strings.TrimSpace(q.Get("serviceName")),
		Mode:          strings.TrimSpace(q.Get("mode")),
		Security:      security,
		SNI:           strings.TrimSpace(q.Get("sni")),
		Fingerprint:   strings.TrimSpace(q.Get("fp")),
		ALPN:          alpn,
		PublicKey:     strings.TrimSpace(q.Get("pbk")),
		ShortID:       strings.TrimSpace(q.Get("sid")),
		SpiderX:       strings.TrimSpace(q.Get("spx")),
		AllowInsecure: allowInsecure,
	}
	tag := strings.TrimSpace(u.Fragment)
	if tag == "" {
		tag = "vless-" + host
	}
	return &ParsedOutboundResult{
		Protocol: "vless",
		Tag:      tag,
		Settings: cfg,
	}, nil
}

func parseVMessURI(uriStr string) (*ParsedOutboundResult, error) {
	encoded := strings.TrimSpace(uriStr[len("vmess://"):])
	if encoded == "" {
		return nil, errors.New("empty vmess payload")
	}

	var decoded []byte
	var err error
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		decoded, err = enc.DecodeString(encoded)
		if err == nil {
			break
		}
	}
	if err != nil {
		return nil, errors.New("invalid base64 in vmess URI")
	}

	var rawMap map[string]any
	if err := json.Unmarshal(decoded, &rawMap); err != nil {
		return nil, errors.New("invalid JSON in vmess URI")
	}

	getStr := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := rawMap[k]; ok && v != nil {
				switch t := v.(type) {
				case string:
					if strings.TrimSpace(t) != "" {
						return strings.TrimSpace(t)
					}
				case float64:
					return strconv.Itoa(int(t))
				}
			}
		}
		return ""
	}

	addr := getStr("add", "address")
	portStr := getStr("port")
	port, err := strconv.Atoi(portStr)
	if err != nil || addr == "" || port < 1 || port > 65535 {
		return nil, errors.New("vmess URI missing valid address or port")
	}
	uuidVal := getStr("id")
	if uuidVal == "" {
		return nil, errors.New("vmess URI missing id")
	}
	alterID, _ := strconv.Atoi(getStr("aid", "alterId"))
	security := strings.ToLower(getStr("scy", "security"))
	if security == "" {
		security = "auto"
	}
	transport := strings.ToLower(getStr("net", "transport"))
	if transport == "" || transport == "tcp" {
		transport = "raw"
	}
	tlsFlag := strings.EqualFold(getStr("tls"), "tls") || strings.EqualFold(getStr("tls"), "true")

	var alpn []string
	if rawALPN := getStr("alpn"); rawALPN != "" {
		for _, p := range strings.Split(rawALPN, ",") {
			if c := strings.TrimSpace(p); c != "" {
				alpn = append(alpn, c)
			}
		}
	}

	serviceName := ""
	pathVal := getStr("path")
	if transport == "grpc" {
		serviceName = pathVal
		pathVal = ""
	}

	cfg := VMessOutboundSettings{
		Address:       addr,
		Port:          port,
		UUID:          uuidVal,
		AlterID:       alterID,
		Security:      security,
		Transport:     transport,
		Path:          pathVal,
		Host:          getStr("host"),
		ServiceName:   serviceName,
		TLS:           tlsFlag,
		SNI:           getStr("sni"),
		ALPN:          alpn,
		Fingerprint:   getStr("fp"),
		AllowInsecure: strings.EqualFold(getStr("allowInsecure", "skip-cert-verify"), "true") || getStr("allowInsecure") == "1",
	}

	tag := getStr("ps", "remark")
	if tag == "" {
		tag = "vmess-" + addr
	}

	return &ParsedOutboundResult{
		Protocol: "vmess",
		Tag:      tag,
		Settings: cfg,
	}, nil
}

func parseWireGuardConf(conf string) (*ParsedOutboundResult, error) {
	var cfg WireGuardOutboundSettings
	cfg.MTU = 1280

	lines := strings.Split(conf, "\n")
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "[") {
			continue
		}
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch key {
		case "privatekey":
			cfg.SecretKey = val
		case "publickey":
			cfg.PublicKey = val
		case "presharedkey":
			cfg.PresharedKey = val
		case "endpoint":
			cfg.Endpoint = val
		case "address":
			for _, part := range strings.Split(val, ",") {
				if p := strings.TrimSpace(part); p != "" {
					cfg.LocalAddresses = append(cfg.LocalAddresses, p)
				}
			}
		case "mtu":
			if m, err := strconv.Atoi(val); err == nil && m > 0 {
				cfg.MTU = m
			}
		case "reserved":
			parts := strings.Split(strings.Trim(val, "[]"), ",")
			if len(parts) == 3 {
				res := make([]int, 0, 3)
				valid := true
				for _, p := range parts {
					n, err := strconv.Atoi(strings.TrimSpace(p))
					if err != nil || n < 0 || n > 255 {
						valid = false
						break
					}
					res = append(res, n)
				}
				if valid {
					cfg.Reserved = res
				}
			}
		}
	}

	if cfg.SecretKey == "" || cfg.PublicKey == "" || cfg.Endpoint == "" {
		return nil, errors.New("WireGuard .conf must include PrivateKey, PublicKey, and Endpoint")
	}
	if len(cfg.LocalAddresses) == 0 {
		cfg.LocalAddresses = []string{"10.0.0.2/32"}
	}

	proto := "wireguard"
	tag := "wg-outbound"
	if strings.Contains(strings.ToLower(cfg.Endpoint), "cloudflareclient.com") || cfg.PublicKey == defaultWARPPublicKey {
		proto = "warp"
		tag = "warp-outbound"
		reserved := cfg.Reserved
		if len(reserved) != 3 {
			reserved = []int{0, 0, 0}
		}
		return &ParsedOutboundResult{
			Protocol: proto,
			Tag:      tag,
			Settings: WARPOutboundSettings{
				SecretKey:      cfg.SecretKey,
				PublicKey:      cfg.PublicKey,
				Endpoint:       cfg.Endpoint,
				LocalAddresses: cfg.LocalAddresses,
				Reserved:       reserved,
				MTU:            cfg.MTU,
			},
		}, nil
	}

	return &ParsedOutboundResult{
		Protocol: proto,
		Tag:      tag,
		Settings: cfg,
	}, nil
}

func registerCloudflareWARP(ctx context.Context, licenseKey string) (*WARPOutboundSettings, error) {
	priv := make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		return nil, err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	privB64 := base64.StdEncoding.EncodeToString(priv)
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	installID := make([]byte, 16)
	_, _ = rand.Read(installID)

	bodyPayload := map[string]any{
		"key":        pubB64,
		"install_id": base64.RawURLEncoding.EncodeToString(installID),
		"fcm_token":  "",
		"tos":        time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"model":      "PC",
		"serial_number": base64.RawURLEncoding.EncodeToString(installID[:8]),
		"locale":     "en_US",
	}
	rawBody, err := json.Marshal(bodyPayload)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.cloudflareclient.com/v0a2158/reg", bytes.NewReader(rawBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	req.Header.Set("CF-Client-Version", "a-6.10-2158")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("cloudflare API returned status %d", resp.StatusCode)
	}

	var parsed struct {
		Config struct {
			ClientID  string `json:"client_id"`
			Interface struct {
				Addresses struct {
					V4 string `json:"v4"`
					V6 string `json:"v6"`
				} `json:"addresses"`
			} `json:"interface"`
			Peers []struct {
				PublicKey string `json:"public_key"`
				Endpoint  struct {
					Host string `json:"host"`
				} `json:"endpoint"`
			} `json:"peers"`
		} `json:"config"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return nil, fmt.Errorf("decode cloudflare response: %w", err)
	}

	reserved := []int{0, 0, 0}
	if parsed.Config.ClientID != "" {
		if cidBytes, decErr := base64.StdEncoding.DecodeString(parsed.Config.ClientID); decErr == nil && len(cidBytes) >= 3 {
			reserved = []int{int(cidBytes[0]), int(cidBytes[1]), int(cidBytes[2])}
		}
	}

	localAddrs := make([]string, 0, 2)
	if v4 := strings.TrimSpace(parsed.Config.Interface.Addresses.V4); v4 != "" {
		if !strings.Contains(v4, "/") {
			v4 += "/32"
		}
		localAddrs = append(localAddrs, v4)
	}
	if v6 := strings.TrimSpace(parsed.Config.Interface.Addresses.V6); v6 != "" {
		if !strings.Contains(v6, "/") {
			v6 += "/128"
		}
		localAddrs = append(localAddrs, v6)
	}
	if len(localAddrs) == 0 {
		localAddrs = []string{"172.16.0.2/32"}
	}

	peerPub := defaultWARPPublicKey
	endpoint := defaultWARPEndpoint
	if len(parsed.Config.Peers) > 0 {
		if strings.TrimSpace(parsed.Config.Peers[0].PublicKey) != "" {
			peerPub = strings.TrimSpace(parsed.Config.Peers[0].PublicKey)
		}
		if strings.TrimSpace(parsed.Config.Peers[0].Endpoint.Host) != "" {
			endpoint = strings.TrimSpace(parsed.Config.Peers[0].Endpoint.Host)
		}
	}

	return &WARPOutboundSettings{
		SecretKey:      privB64,
		PublicKey:      peerPub,
		Endpoint:       endpoint,
		LocalAddresses: localAddrs,
		Reserved:       reserved,
		MTU:            1280,
		LicenseKey:     licenseKey,
	}, nil
}

func resellerCanAccessNode(admin *models.Admin, nodeID int64) bool {
	if len(admin.Permissions.AllowedNodes) == 0 {
		return true
	}
	for _, id := range admin.Permissions.AllowedNodes {
		if id == nodeID {
			return true
		}
	}
	return false
}

func filterOutboundsForReseller(admin *models.Admin, list []models.Outbound) []models.Outbound {
	out := make([]models.Outbound, 0, len(list))
	for _, ob := range list {
		if resellerCanAccessNode(admin, ob.NodeID) {
			out = append(out, ob)
		}
	}
	return out
}

func (s *Server) pushNodeSync(ctx context.Context, nodeID int64) {
	if s.hub != nil && nodeID > 0 {
		_ = s.hub.PushSyncState(ctx, nodeID)
	}
}
