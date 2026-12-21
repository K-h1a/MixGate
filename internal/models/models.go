package models

import (
	"strings"
	"time"
)

const (
	RoleSuperAdmin = "super_admin"
	RoleReseller   = "reseller"

	NodeRoleMix   = "node_mix"
	NodeRoleMixel = "mixel"

	PanelTypeMixGate = "mixgate"
	PanelType3xUI    = "3xui"

	PanelAuthBearer        = "bearer_token"
	PanelAuthCookie        = "cookie_login"
	PanelAuthFederationKey = "federation_key"

	TLSModeVerify = "verify"
	TLSModePin    = "pin"
	TLSModeSkip   = "skip"

	PermReadOnly         = "read_only"
	PermClientManagement = "client_management"
	PermFullControl      = "full_control"

	APIGenAuto     = "auto"
	APIGenV3Modern = "v3_modern"
	APIGenV2Legacy = "v2_legacy"

	PanelStatusOnline    = "online"
	PanelStatusOffline   = "offline"
	PanelStatusAuthError = "auth_error"
)

type AdminPermissions struct {
	AllowedNodes       []int64 `json:"allowed_nodes"`
	AllowedInbounds    []int64 `json:"allowed_inbounds"`
	CanCreateClient    bool    `json:"can_create_client"`
	CanEditClient      bool    `json:"can_edit_client"`
	CanDeleteClient    bool    `json:"can_delete_client"`
	CanManageNodes     bool    `json:"can_manage_nodes"`
	CanViewStats       bool    `json:"can_view_stats"`
	CanManageInbounds  bool    `json:"can_manage_inbounds"`
	CanManageHosts     bool    `json:"can_manage_hosts"`
	CanManageOutbounds bool    `json:"can_manage_outbounds"`
	CanManageRouting   bool    `json:"can_manage_routing"`
	CanViewDocs        bool    `json:"can_view_docs"`
}

type Admin struct {
	ID                int64            `json:"id"`
	Username          string           `json:"username"`
	PasswordHash      string           `json:"-"`
	Role              string           `json:"role"`
	CustomPath        string           `json:"custom_path"`
	TOTPSecretEnc     string           `json:"-"`
	TOTPEnabled       bool             `json:"totp_enabled"`
	PermissionsJSON   string           `json:"-"`
	Permissions       AdminPermissions `json:"permissions"`
	TrafficLimitBytes int64            `json:"traffic_limit_bytes"`
	TrafficUsedBytes  int64            `json:"traffic_used_bytes"`
	MaxClients        int64            `json:"max_clients"`
	ClientCount       int64            `json:"client_count"`
	ExpiresAt         *time.Time       `json:"expires_at"`
	Enabled           bool             `json:"enabled"`
	CreatedAt         time.Time        `json:"created_at"`
}

type TunnelEngineInfo struct {
	Installed bool   `json:"installed"`
	Version   string `json:"version,omitempty"`
	Path      string `json:"path,omitempty"`
	Error     string `json:"error,omitempty"`
}

type NodeEngineStatus struct {
	XrayRunning    bool                        `json:"xray_running"`
	XrayVersion    string                      `json:"xray_version,omitempty"`
	XrayError      string                      `json:"xray_error,omitempty"`
	XrayInbounds   int                         `json:"xray_inbounds"`
	WGRunning      bool                        `json:"wg_running"`
	WGInterfaces   int                         `json:"wg_interfaces"`
	WGPeers        int                         `json:"wg_peers"`
	WGError        string                      `json:"wg_error,omitempty"`
	MTProtoRunning bool                        `json:"mtproto_running"`
	MTProtoError   string                      `json:"mtproto_error,omitempty"`
	ActiveInbounds int                         `json:"active_inbounds"`
	UptimeSec      int64                       `json:"uptime_sec"`
	TunnelEngines  map[string]TunnelEngineInfo `json:"tunnel_engines,omitempty"`
}

type Node struct {
	ID                  int64            `json:"id"`
	NodeUUID            string           `json:"node_uuid"`
	Name                string           `json:"name"`
	Host                string           `json:"host"`
	NodeRole            string           `json:"node_role"`
	AgentVersion        string           `json:"agent_version"`
	CertFingerprint     string           `json:"cert_fingerprint"`
	Status              string           `json:"status"`
	CPUUsage            float64          `json:"cpu_usage"`
	RAMUsage            float64          `json:"ram_usage"`
	DiskUsage           float64          `json:"disk_usage"`
	NetRxRate           int64            `json:"net_rx_rate"`
	NetTxRate           int64            `json:"net_tx_rate"`
	ActiveClients       int              `json:"active_clients"`
	ActiveTunnels       int              `json:"active_tunnels"`
	EngineStatus        NodeEngineStatus `json:"engine_status"`
	UpdateStatus        string           `json:"update_status,omitempty"`
	UpdateTargetVersion string           `json:"update_target_version,omitempty"`
	UpdateMessage       string           `json:"update_message,omitempty"`
	LastError           string           `json:"last_error"`
	ErrorLogs           []string         `json:"error_logs"`
	LastSeen            *time.Time       `json:"last_seen"`
	CreatedAt           time.Time        `json:"created_at"`
}

type EnrollmentToken struct {
	ID         int64     `json:"id"`
	TokenHash  string    `json:"-"`
	TargetType string    `json:"target_type"`
	NodeName   string    `json:"node_name"`
	ExpiresAt  time.Time `json:"expires_at"`
	Used       bool      `json:"used"`
	CreatedAt  time.Time `json:"created_at"`
}

type NodePanelCredentials struct {
	Token      string `json:"token,omitempty"`
	Username   string `json:"username,omitempty"`
	Password   string `json:"password,omitempty"`
	TOTPSecret string `json:"totp_secret,omitempty"`
}

type NodePanel struct {
	ID              int64      `json:"id"`
	Name            string     `json:"name"`
	PanelType       string     `json:"panel_type"`
	BaseURL         string     `json:"base_url"`
	BasePath        string     `json:"base_path"`
	PublicHost      string     `json:"public_host"`
	AuthMode        string     `json:"auth_mode"`
	CredentialsEnc  string     `json:"-"`
	HasCredentials  bool       `json:"has_credentials"`
	TLSMode         string     `json:"tls_mode"`
	PinnedSHA256    string     `json:"pinned_sha256"`
	PermissionLevel string     `json:"permission_level"`
	DetectedVersion string     `json:"detected_version"`
	APIGeneration   string     `json:"api_generation"`
	Status          string     `json:"status"`
	CPUUsage        float64    `json:"cpu_usage"`
	RAMUsage        float64    `json:"ram_usage"`
	OnlineClients   int        `json:"online_clients"`
	InboundCount    int        `json:"inbound_count"`
	LastError       string     `json:"last_error"`
	LastSeen        *time.Time `json:"last_seen"`
	Enabled         bool       `json:"enabled"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

type FederationKey struct {
	ID              int64      `json:"id"`
	Name            string     `json:"name"`
	KeyHash         string     `json:"-"`
	KeyPrefix       string     `json:"key_prefix"`
	PermissionLevel string     `json:"permission_level"`
	AllowedNodeIDs  []int64    `json:"allowed_node_ids"`
	Enabled         bool       `json:"enabled"`
	LastUsedAt      *time.Time `json:"last_used_at"`
	ExpiresAt       *time.Time `json:"expires_at"`
	CreatedAt       time.Time  `json:"created_at"`
}

type RemoteClientBinding struct {
	ID               int64     `json:"id"`
	ClientID         int64     `json:"client_id"`
	NodePanelID      int64     `json:"node_panel_id"`
	NodePanelName    string    `json:"node_panel_name,omitempty"`
	NodePanelType    string    `json:"node_panel_type,omitempty"`
	RemoteInboundID  string    `json:"remote_inbound_id"`
	RemoteClientID   string    `json:"remote_client_id"`
	RemoteEmail      string    `json:"remote_email"`
	ShareLinksEnc    string    `json:"-"`
	ShareLinks       []string  `json:"share_links"`
	TrafficUsedBytes int64     `json:"traffic_used_bytes"`
	Enabled          bool      `json:"enabled"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type TunnelConfig struct {
	MuxConns         int    `json:"mux_conns"`
	ObfsTLS          bool   `json:"obfs_tls"`
	AutoHostID       string `json:"auto_host_id,omitempty"`
	CarryTCP         bool   `json:"carry_tcp"`
	CarryUDP         bool   `json:"carry_udp"`
	Preset           string `json:"preset,omitempty"`
	ConnectionPool   int    `json:"connection_pool,omitempty"`
	ChannelSize      int    `json:"channel_size,omitempty"`
	NoDelay          bool   `json:"nodelay"`
	HeartbeatSec     int    `json:"heartbeat_sec,omitempty"`
	WSPath           string `json:"ws_path,omitempty"`
	TargetHost       string `json:"target_host,omitempty"`
	FallbackMode     string `json:"fallback_mode,omitempty"`
	NoisePrivateKey  string `json:"noise_private_key,omitempty"`
	NoisePublicKey   string `json:"noise_public_key,omitempty"`
	TLSCertPath        string `json:"tls_cert_path,omitempty"`
	TLSKeyPath         string `json:"tls_key_path,omitempty"`
	TLSCertPEM         string `json:"tls_cert_pem,omitempty"`
	TLSKeyPEM          string `json:"tls_key_pem,omitempty"`
	TLSCertFingerprint string `json:"tls_cert_fingerprint,omitempty"`
	SNI                string `json:"sni,omitempty"`
	AggressivePool   bool   `json:"aggressive_pool,omitempty"`
	MuxVersion       int    `json:"mux_version,omitempty"`
	MuxFrameSize     int    `json:"mux_framesize,omitempty"`
	MuxReceiveBuffer int    `json:"mux_recievebuffer,omitempty"`
	MuxStreamBuffer  int    `json:"mux_streambuffer,omitempty"`
	MSS              int    `json:"mss,omitempty"`
	SoRcvBuf         int    `json:"so_rcvbuf,omitempty"`
	SoSndBuf         int    `json:"so_sndbuf,omitempty"`
	DialTimeout      int    `json:"dial_timeout,omitempty"`
	RetryInterval    int    `json:"retry_interval,omitempty"`
}

type Tunnel struct {
	ID                int64        `json:"id"`
	Name              string       `json:"name"`
	IranNodeID        int64        `json:"iran_node_id"`
	IranNodeName      string       `json:"iran_node_name,omitempty"`
	IranNodeHost      string       `json:"iran_node_host,omitempty"`
	ForeignNodeID     int64        `json:"foreign_node_id"`
	ForeignNodeName   string       `json:"foreign_node_name,omitempty"`
	ForeignNodeHost   string       `json:"foreign_node_host,omitempty"`
	InboundID         *int64       `json:"inbound_id"`
	InboundTag        string       `json:"inbound_tag,omitempty"`
	InboundProtocol   string       `json:"inbound_protocol,omitempty"`
	Engine            string       `json:"engine"`
	Mode              string       `json:"mode"`
	Protocol          string       `json:"protocol"`
	ListenPort        int          `json:"listen_port"`
	TargetPort        int          `json:"target_port"`
	TransportPort     int          `json:"transport_port"`
	MTU               int          `json:"mtu"`
	KeepaliveSec      int          `json:"keepalive_sec"`
	PSKEnc            string       `json:"-"`
	PSK               string       `json:"-"`
	ConfigEnc         string       `json:"-"`
	Config            TunnelConfig `json:"config"`
	TrafficLimitBytes    int64        `json:"traffic_limit_bytes"`
	SendProxyProtocol    bool         `json:"send_proxy_protocol"`
	ProxyProtocolVersion int          `json:"proxy_protocol_version"`
	Enabled              bool         `json:"enabled"`
	Status            string       `json:"status"`
	LatencyMs         float64      `json:"latency_ms"`
	PacketLoss        float64      `json:"packet_loss"`
	RxBytes           int64        `json:"rx_bytes"`
	TxBytes           int64        `json:"tx_bytes"`
	ActiveConns       int          `json:"active_conns"`
	LastError         string       `json:"last_error"`
	IranError         string       `json:"iran_error"`
	ForeignError      string       `json:"foreign_error"`
	LastCheckedAt     *time.Time   `json:"last_checked_at"`
	CreatedAt         time.Time    `json:"created_at"`
	UpdatedAt         time.Time    `json:"updated_at"`
}

type Inbound struct {
	ID                  int64     `json:"id"`
	NodeID              int64     `json:"node_id"`
	NodeName            string    `json:"node_name,omitempty"`
	NodeHost            string    `json:"node_host,omitempty"`
	Tag                 string    `json:"tag"`
	Remark              string    `json:"remark"`
	Protocol            string    `json:"protocol"`
	Engine              string    `json:"engine"`
	ListenPort          int       `json:"listen_port"`
	SettingsEnc         string    `json:"-"`
	SettingsJSON        string    `json:"settings_json"`
	AcceptProxyProtocol bool      `json:"accept_proxy_protocol"`
	TotalBytes          int64     `json:"total_bytes"`
	UsedBytes           int64     `json:"used_bytes"`
	ExpiryTime          int64     `json:"expiry_time"`
	TrafficReset        string    `json:"traffic_reset"`
	LastResetAt         int64     `json:"last_reset_at"`
	ClientCount         int64     `json:"client_count"`
	Enabled             bool      `json:"enabled"`
	CreatedAt           time.Time `json:"created_at"`
}

func (inb *Inbound) DisplayRemark() string {
	if inb == nil {
		return ""
	}
	if r := strings.TrimSpace(inb.Remark); r != "" {
		return r
	}
	return strings.TrimSpace(inb.Tag)
}

func (inb *Inbound) IsDepleted() bool {
	return inb != nil && inb.TotalBytes > 0 && inb.UsedBytes >= inb.TotalBytes
}

func (inb *Inbound) IsExpired(now time.Time) bool {
	return inb != nil && inb.ExpiryTime > 0 && now.Unix() >= inb.ExpiryTime
}

func (inb *Inbound) QuotaActive(now time.Time) bool {
	return inb != nil && inb.Enabled && !inb.IsDepleted() && !inb.IsExpired(now)
}

type InboundHost struct {
	ID               string    `json:"id"`
	InboundID        int64     `json:"inbound_id"`
	InboundTag       string    `json:"inbound_tag,omitempty"`
	InboundProtocol  string    `json:"inbound_protocol,omitempty"`
	InboundPort      int       `json:"inbound_port,omitempty"`
	NodeID           int64     `json:"node_id,omitempty"`
	NodeName         string    `json:"node_name,omitempty"`
	NodeHost         string    `json:"node_host,omitempty"`
	Remark           string    `json:"remark"`
	Address          string    `json:"address"`
	Port             int       `json:"port"`
	Security         string    `json:"security"`
	SNI              string    `json:"sni"`
	HTTPHost         string    `json:"http_host"`
	Path             string    `json:"path"`
	Fingerprint      string    `json:"fingerprint"`
	ALPN             []string  `json:"alpn"`
	PinnedCertSHA256 string    `json:"pinned_cert_sha256"`
	ECHConfigList    string    `json:"ech_config_list"`
	XHTTPExtraJSON   string    `json:"xhttp_extra_json"`
	AllowInsecure    bool      `json:"allow_insecure"`
	Enabled          bool      `json:"enabled"`
	SortOrder        int       `json:"sort_order"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type ClientGroup struct {
	ID                int64     `json:"id"`
	Name              string    `json:"name"`
	Color             string    `json:"color"`
	Description       string    `json:"description"`
	DefaultInboundIDs []int64   `json:"default_inbound_ids"`
	ClientCount       int64     `json:"client_count"`
	CreatedAt         time.Time `json:"created_at"`
}

type ClientInbound struct {
	ID              int64     `json:"id"`
	ClientID        int64     `json:"client_id"`
	InboundID       int64     `json:"inbound_id"`
	InboundTag      string    `json:"inbound_tag,omitempty"`
	InboundProtocol string    `json:"inbound_protocol,omitempty"`
	NodeID          int64     `json:"node_id,omitempty"`
	NodeName        string    `json:"node_name,omitempty"`
	UUID            string    `json:"uuid,omitempty"`
	Password        string    `json:"password,omitempty"`
	WGPrivateKeyEnc string    `json:"-"`
	WGPrivateKey    string    `json:"-"`
	WGPublicKey     string    `json:"wg_public_key,omitempty"`
	WGIP            string    `json:"wg_ip,omitempty"`
	Flow            string    `json:"flow,omitempty"`
	ConfigEnc       string    `json:"-"`
	ConfigJSON      string    `json:"config_json,omitempty"`
	LastRxBytes     int64     `json:"last_rx_bytes"`
	LastTxBytes     int64     `json:"last_tx_bytes"`
	UploadBytes     int64     `json:"upload_bytes"`
	DownloadBytes   int64     `json:"download_bytes"`
	Enabled         bool      `json:"enabled"`
	CreatedAt       time.Time `json:"created_at"`
}

type ClientOnlineIP struct {
	IP       string `json:"ip"`
	NodeID   int64  `json:"node_id"`
	NodeName string `json:"node_name"`
}

type Client struct {
	ID                int64           `json:"id"`
	AdminID           int64           `json:"admin_id"`
	AdminUsername     string          `json:"admin_username,omitempty"`
	InboundID         int64           `json:"inbound_id"`
	InboundTag        string          `json:"inbound_tag,omitempty"`
	InboundProtocol   string          `json:"inbound_protocol,omitempty"`
	NodeID            int64           `json:"node_id,omitempty"`
	NodeName          string          `json:"node_name,omitempty"`
	GroupID           *int64          `json:"group_id"`
	GroupName         string          `json:"group_name,omitempty"`
	GroupColor        string          `json:"group_color,omitempty"`
	Note              string          `json:"note"`
	InboundIDs        []int64         `json:"inbound_ids,omitempty"`
	AttachedInbounds  []ClientInbound `json:"attached_inbounds,omitempty"`
	EmailOrName       string          `json:"email_or_name"`
	SubToken          string          `json:"sub_token"`
	ConfigEnc         string          `json:"-"`
	ConfigJSON        string          `json:"config_json"`
	TrafficLimitBytes int64           `json:"traffic_limit_bytes"`
	TrafficUsedBytes  int64           `json:"traffic_used_bytes"`
	UploadBytes       int64           `json:"upload_bytes"`
	DownloadBytes     int64           `json:"download_bytes"`
	LastRxBytes       int64           `json:"last_rx_bytes"`
	LastTxBytes       int64           `json:"last_tx_bytes"`
	ExpiryTime        *time.Time      `json:"expiry_time"`
	OnHold            bool            `json:"on_hold"`
	OnHoldDurationSec int64           `json:"on_hold_duration_sec"`
	FirstConnectedAt  *time.Time      `json:"first_connected_at"`
	MaxDevices        int             `json:"max_devices"`
	Online            bool             `json:"online"`
	LastOnlineAt      *time.Time       `json:"last_online_at"`
	OnlineIPs         []string         `json:"online_ips,omitempty"`
	OnlineDeviceCount int              `json:"online_device_count"`
	OnlineIPNodes     []ClientOnlineIP `json:"online_ip_nodes,omitempty"`
	LastHandshake     *time.Time      `json:"last_handshake"`
	FlappingCount     int             `json:"flapping_count"`
	Throttled         bool            `json:"throttled"`
	Enabled           bool            `json:"enabled"`
	DeletedAt         *time.Time      `json:"deleted_at"`
	CreatedAt         time.Time       `json:"created_at"`
}

type TrafficPoint struct {
	Timestamp      string `json:"timestamp"`
	RxBytes        int64  `json:"rx_bytes"`
	TxBytes        int64  `json:"tx_bytes"`
	OnlineClients  int    `json:"online_clients"`
	TCPConnections int    `json:"tcp_connections"`
	UDPConnections int    `json:"udp_connections"`
}

type DashboardInfo struct {
	MasterVersion    string         `json:"master_version"`
	DBEngine         string         `json:"db_engine"`
	XrayVersion      string         `json:"xray_version,omitempty"`
	PanelUptimeSec   int64          `json:"panel_uptime_sec"`
	AutoUpdateAgents bool           `json:"auto_update_agents"`
	TotalUsers       int64          `json:"total_users"`
	OnlineUsers      int64          `json:"online_users"`
	DeletedClients   int64          `json:"deleted_clients"`
	TotalTraffic     int64          `json:"total_traffic_bytes"`
	OnlineNodes      int            `json:"online_nodes"`
	TotalNodes       int            `json:"total_nodes"`
	TCPConnections   int            `json:"tcp_connections"`
	UDPConnections   int            `json:"udp_connections"`
	Nodes            []Node         `json:"nodes"`
	NodePanels       []NodePanel    `json:"node_panels"`
	Tunnels          []Tunnel       `json:"tunnels"`
	TrafficTimeline  []TrafficPoint `json:"traffic_timeline"`
	LiveMetrics      []TrafficPoint `json:"live_metrics"`
}

type Outbound struct {
	ID                 int64      `json:"id"`
	NodeID             int64      `json:"node_id"`
	NodeName           string     `json:"node_name,omitempty"`
	NodeHost           string     `json:"node_host,omitempty"`
	Tag                string     `json:"tag"`
	Protocol           string     `json:"protocol"`
	SettingsEnc        string     `json:"-"`
	SettingsJSON       string     `json:"settings_json"`
	Enabled            bool       `json:"enabled"`
	LastPingMs         *int       `json:"last_ping_ms"`
	LastTestedAt       *time.Time `json:"last_tested_at"`
	BoundInboundsCount int64      `json:"bound_inbounds_count"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

type RoutingRule struct {
	ID               int64     `json:"id"`
	NodeID           int64     `json:"node_id"`
	NodeName         string    `json:"node_name,omitempty"`
	InboundID        int64     `json:"inbound_id"`
	InboundTag       string    `json:"inbound_tag,omitempty"`
	InboundProtocol  string    `json:"inbound_protocol,omitempty"`
	InboundEngine    string    `json:"inbound_engine,omitempty"`
	OutboundID       *int64    `json:"outbound_id"`
	OutboundTag      string    `json:"outbound_tag,omitempty"`
	OutboundProtocol string    `json:"outbound_protocol,omitempty"`
	UseWARP          bool      `json:"use_warp"`
	WARPOutboundID   *int64    `json:"warp_outbound_id"`
	WARPOutboundTag  string    `json:"warp_outbound_tag,omitempty"`
	WARPMode         string    `json:"warp_mode"`
	WARPDomains      []string  `json:"warp_domains"`
	IPBlacklist      []string  `json:"ip_blacklist"`
	IPWhitelist      []string  `json:"ip_whitelist"`
	WhitelistMode    string    `json:"whitelist_mode"`
	BlockPrivateIPs  bool      `json:"block_private_ips"`
	Enabled          bool      `json:"enabled"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type Setting struct {
	Key       string    `json:"key"`
	Value     string    `json:"value"`
	IsSecret  bool      `json:"is_secret"`
	UpdatedAt time.Time `json:"updated_at"`
}

type AuditLog struct {
	ID          int64     `json:"id"`
	AdminID     *int64    `json:"admin_id"`
	AdminName   string    `json:"admin_username,omitempty"`
	Action      string    `json:"action"`
	TargetType  string    `json:"target_type"`
	TargetID    string    `json:"target_id"`
	IPAddress   string    `json:"ip_address"`
	DetailsJSON string    `json:"details_json"`
	CreatedAt   time.Time `json:"created_at"`
}

type PanelSettings struct {
	PanelDomain              string `json:"panel_domain"`
	SubDomain                string `json:"sub_domain"`
	StrictDomainLock         bool   `json:"strict_domain_lock"`
	PanelPath                string `json:"panel_path,omitempty"`
	EffectiveSubHost         string `json:"effective_sub_host"`
	EffectiveSubURL          string `json:"effective_sub_url"`
	PanelPort                int    `json:"panel_port"`
	SubPort                  int    `json:"sub_port"`
	GlobalDNS                string `json:"global_dns"`
	PanelEnabled             bool   `json:"panel_enabled"`
	SubTheme                 string `json:"sub_theme"`
	SubBrandTitle            string `json:"sub_brand_title"`
	SubSupportURL            string `json:"sub_support_url"`
	SubAnnouncement          string `json:"sub_announcement"`
	SubCustomTemplateEnabled bool   `json:"sub_custom_template_enabled"`
	HasCustomSubTemplate     bool   `json:"has_custom_sub_template"`
	AutoConfigProfile        string `json:"autoconfig_default_profile"`
	AutoUpdateAgents         bool   `json:"auto_update_agents"`
	EngineStealthAlias       string `json:"engine_stealth_alias"`
	AntiBanBlockPrivate      bool   `json:"antiban_block_private"`
	AntiBanBlockBitTorrent   bool   `json:"antiban_block_bittorrent"`
	AntiBanBlockAbusePorts   bool   `json:"antiban_block_abuse_ports"`
	RemarkModel              string `json:"remark_model"`
	RemarkPreset             string `json:"remark_preset"`
}

const (
	ClientStatusActive   = "active"
	ClientStatusOnHold   = "on_hold"
	ClientStatusExpired  = "expired"
	ClientStatusDepleted = "depleted"
	ClientStatusDisabled = "disabled"

	NotifyChannelTelegram = "telegram"
	NotifyChannelWebhook  = "webhook"
	NotifyStatusSent      = "sent"
	NotifyStatusFailed    = "failed"
)

type APIKey struct {
	ID           int64      `json:"id"`
	AdminID      int64      `json:"admin_id"`
	AdminName    string     `json:"admin_username,omitempty"`
	Name         string     `json:"name"`
	KeyHash      string     `json:"-"`
	KeyPrefix    string     `json:"key_prefix"`
	Scopes       []string   `json:"scopes"`
	RateLimitRPM int        `json:"rate_limit_rpm"`
	Enabled      bool       `json:"enabled"`
	LastUsedAt   *time.Time `json:"last_used_at"`
	ExpiresAt    *time.Time `json:"expires_at"`
	CreatedAt    time.Time  `json:"created_at"`
}

type Webhook struct {
	ID              int64      `json:"id"`
	Name            string     `json:"name"`
	URL             string     `json:"url"`
	SecretEnc       string     `json:"-"`
	Secret          string     `json:"-"`
	Events          []string   `json:"events"`
	Enabled         bool       `json:"enabled"`
	LastStatusCode  int        `json:"last_status_code"`
	LastError       string     `json:"last_error"`
	LastTriggeredAt *time.Time `json:"last_triggered_at"`
	CreatedAt       time.Time  `json:"created_at"`
}

type NotificationLog struct {
	ID           int64     `json:"id"`
	Channel      string    `json:"channel"`
	EventType    string    `json:"event_type"`
	Status       string    `json:"status"`
	Summary      string    `json:"summary"`
	ErrorMessage string    `json:"error_message"`
	CreatedAt    time.Time `json:"created_at"`
}

type ExportedConfigItem struct {
	Label           string `json:"label"`
	HostID          string `json:"host_id,omitempty"`
	InboundID       int64  `json:"inbound_id,omitempty"`
	InboundTag      string `json:"inbound_tag,omitempty"`
	Protocol        string `json:"protocol,omitempty"`
	Address         string `json:"address,omitempty"`
	Port            int    `json:"port,omitempty"`
	Filename        string `json:"filename"`
	Content         string `json:"content"`
	ShareURI        string `json:"share_uri,omitempty"`
	IsRemote        bool   `json:"is_remote,omitempty"`
	RemotePanelName string `json:"remote_panel_name,omitempty"`
	RemotePanelType string `json:"remote_panel_type,omitempty"`
	RemoteProtocol  string `json:"remote_protocol,omitempty"`
}

func (c *Client) Status(now time.Time) string {
	if !c.Enabled {
		if c.TrafficLimitBytes > 0 && c.TrafficUsedBytes >= c.TrafficLimitBytes {
			return ClientStatusDepleted
		}
		if c.ExpiryTime != nil && now.After(*c.ExpiryTime) {
			return ClientStatusExpired
		}
		return ClientStatusDisabled
	}
	if c.TrafficLimitBytes > 0 && c.TrafficUsedBytes >= c.TrafficLimitBytes {
		return ClientStatusDepleted
	}
	if c.ExpiryTime != nil && now.After(*c.ExpiryTime) {
		return ClientStatusExpired
	}
	if c.OnHold && c.FirstConnectedAt == nil {
		return ClientStatusOnHold
	}
	return ClientStatusActive
}

func (c *Client) RemainingBytes() int64 {
	if c.TrafficLimitBytes <= 0 {
		return -1
	}
	rem := c.TrafficLimitBytes - c.TrafficUsedBytes
	if rem < 0 {
		return 0
	}
	return rem
}

func (c *Client) RemainingDays(now time.Time) int64 {
	if c.OnHold && c.FirstConnectedAt == nil {
		return c.OnHoldDurationSec / 86400
	}
	if c.ExpiryTime == nil {
		return -1
	}
	d := c.ExpiryTime.Sub(now)
	if d <= 0 {
		return 0
	}
	return int64((d + 24*time.Hour - 1) / (24 * time.Hour))
}
