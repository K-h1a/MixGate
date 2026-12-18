package agenthub

import (
	"encoding/json"

	"mixgate/internal/models"
	"mixgate/internal/netprobe"
)

const (
	TypeHeartbeatTelemetry = "HEARTBEAT_TELEMETRY"
	TypeSyncState          = "SYNC_STATE"
	TypeSyncAck            = "SYNC_ACK"
	TypeNodeError          = "NODE_ERROR"
	TypeProbeReality       = "PROBE_REALITY"
	TypeProbeRealityResult = "PROBE_REALITY_RESULT"
	TypeTestOutbound       = "TEST_OUTBOUND"
	TypeTestOutboundResult = "TEST_OUTBOUND_RESULT"
	TypeSyncTunnels        = "SYNC_TUNNELS"
	TypeTunnelTelemetry    = "TUNNEL_TELEMETRY"
	TypeProbeNetwork       = "PROBE_NETWORK"
	TypeProbeNetworkResult = "PROBE_NETWORK_RESULT"
	TypeTestTunnel         = "TEST_TUNNEL"
	TypeTestTunnelResult   = "TEST_TUNNEL_RESULT"
	TypeSelfUpdate         = "SELF_UPDATE"
	TypeUpdateStatus       = "UPDATE_STATUS"
	TypeRestartEngine      = "RESTART_ENGINE"
	TypeSetXrayVersion     = "SET_XRAY_VERSION"
)

type Envelope struct {
	Type    string          `json:"type"`
	Seq     int64           `json:"seq,omitempty"`
	Payload json.RawMessage `json:"payload"`
}

func IsAllowedMessageType(msgType string) bool {
	switch msgType {
	case TypeHeartbeatTelemetry, TypeSyncState, TypeSyncAck, TypeNodeError,
		TypeProbeReality, TypeProbeRealityResult,
		TypeTestOutbound, TypeTestOutboundResult,
		TypeSyncTunnels, TypeTunnelTelemetry,
		TypeProbeNetwork, TypeProbeNetworkResult,
		TypeTestTunnel, TypeTestTunnelResult,
		TypeSelfUpdate, TypeUpdateStatus, TypeRestartEngine, TypeSetXrayVersion:
		return true
	default:
		return false
	}
}

type AntiBanPolicy struct {
	BlockPrivate    bool `json:"block_private"`
	BlockBitTorrent bool `json:"block_bittorrent"`
	BlockAbusePorts bool `json:"block_abuse_ports"`
}

type SelfUpdatePayload struct {
	TargetVersion  string `json:"target_version"`
	ExpectedSHA256 string `json:"expected_sha256"`
	Force          bool   `json:"force,omitempty"`
}

type UpdateStatusPayload struct {
	Status        string `json:"status"`
	TargetVersion string `json:"target_version,omitempty"`
	Message       string `json:"message,omitempty"`
	UpdatedAtUnix int64  `json:"updated_at_unix,omitempty"`
}

type RestartEnginePayload struct {
	Engine string `json:"engine,omitempty"`
}

type SetXrayVersionPayload struct {
	Version string `json:"version"`
}

type SyncClient struct {
	ClientID    int64           `json:"client_id"`
	AdminID     int64           `json:"admin_id"`
	EmailOrName string          `json:"email_or_name"`
	Enabled     bool            `json:"enabled"`
	MaxDevices  int             `json:"max_devices"`
	Config      json.RawMessage `json:"config"`
}

type SyncInbound struct {
	InboundID  int64           `json:"inbound_id"`
	Tag        string          `json:"tag"`
	Protocol   string          `json:"protocol"`
	Engine     string          `json:"engine"`
	ListenPort int             `json:"listen_port"`
	Enabled    bool            `json:"enabled"`
	Settings   json.RawMessage `json:"settings"`
	Clients    []SyncClient    `json:"clients"`
}

type SyncOutbound struct {
	OutboundID int64           `json:"outbound_id"`
	Tag        string          `json:"tag"`
	Protocol   string          `json:"protocol"`
	Enabled    bool            `json:"enabled"`
	Settings   json.RawMessage `json:"settings"`
}

type SyncRoutingRule struct {
	RuleID          int64    `json:"rule_id"`
	InboundID       int64    `json:"inbound_id"`
	InboundTag      string   `json:"inbound_tag"`
	InboundEngine   string   `json:"inbound_engine"`
	OutboundID      *int64   `json:"outbound_id,omitempty"`
	UseWARP         bool     `json:"use_warp"`
	WARPOutboundID  *int64   `json:"warp_outbound_id,omitempty"`
	WARPMode        string   `json:"warp_mode"`
	WARPDomains     []string `json:"warp_domains,omitempty"`
	IPBlacklist     []string `json:"ip_blacklist,omitempty"`
	IPWhitelist     []string `json:"ip_whitelist,omitempty"`
	WhitelistMode   string   `json:"whitelist_mode"`
	BlockPrivateIPs bool     `json:"block_private_ips"`
	Enabled         bool     `json:"enabled"`
}

type SyncStatePayload struct {
	NodeID        int64             `json:"node_id"`
	Version       int64             `json:"version"`
	MasterVersion string            `json:"master_version,omitempty"`
	EngineAlias   string            `json:"engine_alias,omitempty"`
	AntiBan       *AntiBanPolicy    `json:"anti_ban,omitempty"`
	Inbounds      []SyncInbound     `json:"inbounds"`
	Outbounds     []SyncOutbound    `json:"outbounds,omitempty"`
	RoutingRules  []SyncRoutingRule `json:"routing_rules,omitempty"`
}

type SyncAckPayload struct {
	Version int64  `json:"version"`
	Success bool   `json:"success"`
	Message string `json:"message,omitempty"`
}

type PeerTrafficStat struct {
	ClientID          int64    `json:"client_id"`
	InboundID         int64    `json:"inbound_id"`
	Identifier        string   `json:"identifier"`
	RxBytes           int64    `json:"rx_bytes"`
	TxBytes           int64    `json:"tx_bytes"`
	IsDelta           bool     `json:"is_delta,omitempty"`
	LastHandshakeUnix int64    `json:"last_handshake_unix"`
	EndpointIP        string   `json:"endpoint_ip,omitempty"`
	OnlineIPs         []string `json:"online_ips,omitempty"`
	Online            bool     `json:"online"`
}

type FlappingEvent struct {
	ClientID       int64    `json:"client_id"`
	InboundID      int64    `json:"inbound_id"`
	PublicKey      string   `json:"public_key"`
	DistinctIPs    []string `json:"distinct_ips"`
	WindowSeconds  int      `json:"window_seconds"`
	DetectedAtUnix int64    `json:"detected_at_unix"`
}

type HeartbeatPayload struct {
	AgentVersion      string                  `json:"agent_version"`
	AgentArch         string                  `json:"agent_arch,omitempty"`
	CPUUsage          float64                 `json:"cpu_usage"`
	RAMUsage          float64                 `json:"ram_usage"`
	DiskUsage         float64                 `json:"disk_usage"`
	NetRxRate         int64                   `json:"net_rx_rate"`
	NetTxRate         int64                   `json:"net_tx_rate"`
	ActiveConnections int                     `json:"active_connections"`
	EngineStatus      models.NodeEngineStatus `json:"engine_status"`
	UpdateStatus      *UpdateStatusPayload    `json:"update_status,omitempty"`
	PeerStats         []PeerTrafficStat       `json:"peer_stats"`
	TunnelStats       []TunnelTelemetryItem   `json:"tunnel_stats,omitempty"`
	FlappingEvents    []FlappingEvent         `json:"flapping_events,omitempty"`
	Errors            []string                `json:"errors,omitempty"`
}

type SyncTunnelItem struct {
	TunnelID       int64  `json:"tunnel_id"`
	Name           string `json:"name"`
	Role           string `json:"role"`
	Mode           string `json:"mode"`
	Protocol       string `json:"protocol"`
	CarryTCP       bool   `json:"carry_tcp"`
	CarryUDP       bool   `json:"carry_udp"`
	Preset         string `json:"preset,omitempty"`
	ListenPort     int    `json:"listen_port"`
	TargetHost     string `json:"target_host,omitempty"`
	TargetPort     int    `json:"target_port"`
	TransportPort  int    `json:"transport_port"`
	PeerHost       string `json:"peer_host"`
	MTU            int    `json:"mtu"`
	KeepaliveSec   int    `json:"keepalive_sec"`
	HeartbeatSec   int    `json:"heartbeat_sec,omitempty"`
	PSK            string `json:"psk"`
	MuxConns       int    `json:"mux_conns"`
	ConnectionPool int    `json:"connection_pool,omitempty"`
	ChannelSize    int    `json:"channel_size,omitempty"`
	NoDelay        bool   `json:"nodelay"`
	ObfsTLS        bool   `json:"obfs_tls"`
	WSPath         string `json:"ws_path,omitempty"`
	Enabled        bool   `json:"enabled"`
}

type SyncTunnelsPayload struct {
	NodeID        int64            `json:"node_id"`
	Version       int64            `json:"version"`
	MasterVersion string           `json:"master_version,omitempty"`
	Tunnels       []SyncTunnelItem `json:"tunnels"`
}

type TunnelTelemetryItem struct {
	TunnelID   int64   `json:"tunnel_id"`
	Status     string  `json:"status"`
	LatencyMs  float64 `json:"latency_ms"`
	JitterMs   float64 `json:"jitter_ms,omitempty"`
	PacketLoss float64 `json:"packet_loss"`
	RxBytes    int64   `json:"rx_bytes"`
	TxBytes    int64   `json:"tx_bytes"`
	LastError  string  `json:"last_error,omitempty"`
}

type TestTunnelRequestPayload struct {
	RequestID string `json:"request_id"`
	TunnelID  int64  `json:"tunnel_id"`
	TimeoutMs int    `json:"timeout_ms"`
}

type TestTunnelResponsePayload struct {
	RequestID      string  `json:"request_id"`
	TunnelID       int64   `json:"tunnel_id"`
	Reachable      bool    `json:"reachable"`
	TargetPortOpen bool    `json:"target_port_open"`
	LatencyMs      float64 `json:"latency_ms"`
	JitterMs       float64 `json:"jitter_ms"`
	PacketLoss     float64 `json:"packet_loss"`
	Error          string  `json:"error,omitempty"`
	Detail         string  `json:"detail,omitempty"`
}

type TunnelTelemetryPayload struct {
	Tunnels []TunnelTelemetryItem `json:"tunnels"`
}

type ProbeNetworkRequestPayload struct {
	RequestID string                       `json:"request_id"`
	Request   netprobe.NetworkProbeRequest `json:"request"`
}

type ProbeNetworkResponsePayload struct {
	RequestID string                      `json:"request_id"`
	Result    netprobe.NetworkProbeResult `json:"result"`
	Error     string                      `json:"error,omitempty"`
}

type NodeErrorPayload struct {
	Engine  string `json:"engine"`
	Message string `json:"message"`
}

type ProbeRealityRequestPayload struct {
	RequestID string   `json:"request_id"`
	Targets   []string `json:"targets"`
	Xver      int      `json:"xver"`
	TimeoutMs int      `json:"timeout_ms"`
}

type ProbeRealityResponsePayload struct {
	RequestID string                        `json:"request_id"`
	Results   []netprobe.RealityProbeResult `json:"results"`
	Error     string                        `json:"error,omitempty"`
}

type TestOutboundRequestPayload struct {
	RequestID  string `json:"request_id"`
	OutboundID int64  `json:"outbound_id"`
	Protocol   string `json:"protocol"`
	Endpoint   string `json:"endpoint"`
	TimeoutMs  int    `json:"timeout_ms"`
}

type TestOutboundResponsePayload struct {
	RequestID string `json:"request_id"`
	Reachable bool   `json:"reachable"`
	PingMs    int    `json:"ping_ms"`
	Error     string `json:"error,omitempty"`
}
