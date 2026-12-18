package xray

type Fallback struct {
	Name string `json:"name,omitempty"`
	ALPN string `json:"alpn,omitempty"`
	Path string `json:"path,omitempty"`
	Dest string `json:"dest"`
	Xver int    `json:"xver,omitempty"`
}

type RawSettings struct {
	HeaderType          string            `json:"header_type,omitempty"`
	HTTPPath            string            `json:"http_path,omitempty"`
	HTTPHost            string            `json:"http_host,omitempty"`
	HTTPHeaders         map[string]string `json:"http_headers,omitempty"`
	AcceptProxyProtocol bool              `json:"accept_proxy_protocol,omitempty"`
}

type XHTTPSettings struct {
	Path                 string `json:"path,omitempty"`
	Host                 string `json:"host,omitempty"`
	Mode                 string `json:"mode,omitempty"`
	NoSSEHeader          bool   `json:"no_sse_header,omitempty"`
	ScMaxEachPostBytes   string `json:"sc_max_each_post_bytes,omitempty"`
	ScMinPostsIntervalMs string `json:"sc_min_posts_interval_ms,omitempty"`
	XPaddingBytes        string `json:"x_padding_bytes,omitempty"`
}

type WSSettings struct {
	Path                string            `json:"path,omitempty"`
	Host                string            `json:"host,omitempty"`
	Headers             map[string]string `json:"headers,omitempty"`
	HeartbeatPeriod     int               `json:"heartbeat_period,omitempty"`
	AcceptProxyProtocol bool              `json:"accept_proxy_protocol,omitempty"`
}

type GRPCSettings struct {
	ServiceName string `json:"service_name,omitempty"`
	Authority   string `json:"authority,omitempty"`
	MultiMode   bool   `json:"multi_mode,omitempty"`
}

type HTTPUpgradeSettings struct {
	Path                string `json:"path,omitempty"`
	Host                string `json:"host,omitempty"`
	AcceptProxyProtocol bool   `json:"accept_proxy_protocol,omitempty"`
}

type KCPSettings struct {
	MTU              int    `json:"mtu,omitempty"`
	TTI              int    `json:"tti,omitempty"`
	UplinkCapacity   int    `json:"uplink_capacity,omitempty"`
	DownlinkCapacity int    `json:"downlink_capacity,omitempty"`
	Congestion       bool   `json:"congestion,omitempty"`
	Seed             string `json:"seed,omitempty"`
	HeaderType       string `json:"header_type,omitempty"`
}

type TLSSettings struct {
	ServerName       string   `json:"server_name,omitempty"`
	ALPN             []string `json:"alpn,omitempty"`
	MinVersion       string   `json:"min_version,omitempty"`
	MaxVersion       string   `json:"max_version,omitempty"`
	CipherSuites     string   `json:"cipher_suites,omitempty"`
	Fingerprint      string   `json:"fingerprint,omitempty"`
	CertMode         string   `json:"cert_mode,omitempty"`
	CertFile         string   `json:"cert_file,omitempty"`
	KeyFile          string   `json:"key_file,omitempty"`
	CertInline       string   `json:"cert_inline,omitempty"`
	KeyInline        string   `json:"key_inline,omitempty"`
	OCSPStapling     int      `json:"ocsp_stapling,omitempty"`
	RejectUnknownSNI bool     `json:"reject_unknown_sni,omitempty"`
	AllowInsecure    bool     `json:"allow_insecure,omitempty"`
}

type RealitySettings struct {
	Show         bool     `json:"show,omitempty"`
	Dest         string   `json:"dest,omitempty"`
	Xver         int      `json:"xver,omitempty"`
	ServerNames  []string `json:"server_names,omitempty"`
	PrivateKey   string   `json:"private_key,omitempty"`
	PublicKey    string   `json:"public_key,omitempty"`
	ShortIds     []string `json:"short_ids,omitempty"`
	SpiderX      string   `json:"spider_x,omitempty"`
	MaxTimeDiff  int64    `json:"max_time_diff,omitempty"`
	MinClientVer string   `json:"min_client_ver,omitempty"`
	MaxClientVer string   `json:"max_client_ver,omitempty"`
	Fingerprint  string   `json:"fingerprint,omitempty"`
}

type SockoptSettings struct {
	TCPFastOpen          bool   `json:"tcp_fast_open,omitempty"`
	TProxy               string `json:"tproxy,omitempty"`
	Mark                 int    `json:"mark,omitempty"`
	AcceptProxyProtocol  bool   `json:"accept_proxy_protocol,omitempty"`
	TCPKeepAliveInterval int    `json:"tcp_keep_alive_interval,omitempty"`
	TCPCongestion        string `json:"tcp_congestion,omitempty"`
}

type StreamSettings struct {
	Network     string              `json:"network,omitempty"`
	Security    string              `json:"security,omitempty"`
	Raw         RawSettings         `json:"raw,omitempty"`
	XHTTP       XHTTPSettings       `json:"xhttp,omitempty"`
	WS          WSSettings          `json:"ws,omitempty"`
	GRPC        GRPCSettings        `json:"grpc,omitempty"`
	HTTPUpgrade HTTPUpgradeSettings `json:"httpupgrade,omitempty"`
	KCP         KCPSettings         `json:"kcp,omitempty"`
	TLS         TLSSettings         `json:"tls,omitempty"`
	Reality     RealitySettings     `json:"reality,omitempty"`
	Sockopt     SockoptSettings     `json:"sockopt,omitempty"`
}

type SniffingSettings struct {
	Enabled      bool     `json:"enabled"`
	DestOverride []string `json:"dest_override,omitempty"`
	MetadataOnly bool     `json:"metadata_only,omitempty"`
	RouteOnly    bool     `json:"route_only,omitempty"`
}

type InboundSettings struct {
	ListenIP               string           `json:"listen_ip,omitempty"`
	TotalFlowGB            float64          `json:"total_flow_gb,omitempty"`
	ExpiryDate             string           `json:"expiry_date,omitempty"`
	Decryption             string           `json:"decryption,omitempty"`
	Flow                   string           `json:"flow,omitempty"`
	Fallbacks              []Fallback       `json:"fallbacks,omitempty"`
	SSMethod               string           `json:"ss_method,omitempty"`
	SSPassword             string           `json:"ss_password,omitempty"`
	SSNetwork              string           `json:"ss_network,omitempty"`
	HysteriaUpMbps         int              `json:"hysteria_up_mbps,omitempty"`
	HysteriaDownMbps       int              `json:"hysteria_down_mbps,omitempty"`
	HysteriaObfs           string           `json:"hysteria_obfs,omitempty"`
	HysteriaObfsPassword   string           `json:"hysteria_obfs_password,omitempty"`
	HysteriaPortHopping    string           `json:"hysteria_port_hopping,omitempty"`
	HysteriaIgnoreClientBW bool             `json:"hysteria_ignore_client_bw,omitempty"`
	DokodemoAddress        string           `json:"dokodemo_address,omitempty"`
	DokodemoPort           int              `json:"dokodemo_port,omitempty"`
	DokodemoNetwork        string           `json:"dokodemo_network,omitempty"`
	DokodemoFollowRedirect bool             `json:"dokodemo_follow_redirect,omitempty"`
	Stream                 StreamSettings   `json:"stream,omitempty"`
	Sniffing               SniffingSettings `json:"sniffing,omitempty"`
}

type ClientConfig struct {
	UUID     string `json:"uuid,omitempty"`
	Password string `json:"password,omitempty"`
	Username string `json:"username,omitempty"`
	Flow     string `json:"flow,omitempty"`
}
