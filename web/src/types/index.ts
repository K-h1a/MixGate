export interface AdminPermissions {
  allowed_nodes: number[];
  allowed_inbounds: number[];
  can_create_client: boolean;
  can_edit_client: boolean;
  can_delete_client: boolean;
  can_manage_nodes: boolean;
  can_view_stats: boolean;
  can_manage_inbounds: boolean;
  can_manage_hosts?: boolean;
  can_manage_outbounds: boolean;
  can_manage_routing: boolean;
  can_view_docs: boolean;
}

export interface Admin {
  id: number;
  username: string;
  role: 'super_admin' | 'reseller';
  custom_path: string;
  totp_enabled: boolean;
  permissions: AdminPermissions;
  traffic_limit_bytes: number;
  traffic_used_bytes: number;
  max_clients: number;
  client_count: number;
  expires_at: string | null;
  enabled: boolean;
  created_at: string;
}

export interface PanelSettings {
  panel_domain: string;
  sub_domain: string;
  strict_domain_lock?: boolean;
  panel_path?: string;
  effective_sub_host: string;
  effective_sub_url: string;
  panel_port: number;
  sub_port: number;
  global_dns: string;
  panel_enabled: boolean;
  sub_theme: string;
  sub_brand_title: string;
  sub_support_url: string;
  sub_announcement: string;
  sub_custom_template_enabled?: boolean;
  has_custom_sub_template?: boolean;
  autoconfig_default_profile: string;
  auto_update_agents: boolean;
  engine_stealth_alias: string;
  antiban_block_private: boolean;
  antiban_block_bittorrent: boolean;
  antiban_block_abuse_ports: boolean;
  remark_model?: string;
  remark_preset?: string;
}

export interface AuditLog {
  id: number;
  admin_id: number | null;
  admin_username?: string;
  action: string;
  target_type: string;
  target_id: string;
  ip_address: string;
  details_json: string;
  created_at: string;
}

export interface TOTPSetupResponse {
  secret: string;
  otpauth_uri: string;
}

export interface TunnelEngineInfo {
  installed: boolean;
  version?: string;
  path?: string;
  error?: string;
}

export interface NodeEngineStatus {
  xray_running: boolean;
  xray_version?: string;
  xray_error?: string;
  xray_inbounds: number;
  wg_running: boolean;
  wg_interfaces: number;
  wg_peers: number;
  wg_error?: string;
  active_inbounds: number;
  uptime_sec: number;
  tunnel_engines?: Record<string, TunnelEngineInfo>;
}

export interface NodeServer {
  id: number;
  node_uuid: string;
  name: string;
  host: string;
  node_role: 'node_mix' | 'mixel' | string;
  agent_version: string;
  cert_fingerprint: string;
  status: 'online' | 'offline' | string;
  cpu_usage: number;
  ram_usage: number;
  disk_usage: number;
  net_rx_rate: number;
  net_tx_rate: number;
  active_clients: number;
  active_tunnels: number;
  engine_status?: NodeEngineStatus;
  update_status?: string;
  update_target_version?: string;
  update_message?: string;
  last_error: string;
  error_logs: string[];
  last_seen: string | null;
  created_at: string;
}

export interface EnrollTokenResponse {
  token: string;
  node_name: string;
  target_type: string;
  expires_at: string;
  command: string;
}

export interface TrafficPoint {
  timestamp: string;
  rx_bytes: number;
  tx_bytes: number;
  online_clients: number;
  tcp_connections?: number;
  udp_connections?: number;
}

export interface DashboardInfo {
  master_version: string;
  db_engine?: string;
  xray_version?: string;
  panel_uptime_sec: number;
  auto_update_agents: boolean;
  total_users: number;
  online_users: number;
  deleted_clients: number;
  total_traffic_bytes: number;
  online_nodes: number;
  total_nodes: number;
  tcp_connections?: number;
  udp_connections?: number;
  nodes: NodeServer[];
  node_panels?: NodePanel[];
  tunnels: TunnelItem[];
  traffic_timeline: TrafficPoint[];
  live_metrics?: TrafficPoint[];
}

export interface NginxDNSCheck {
  domain: string;
  resolved_ips?: string[];
  matches_host: boolean;
  error?: string;
}

export interface NginxApplyResult {
  applied: boolean;
  dry_run: boolean;
  nginx_installed: boolean;
  installed_nginx?: boolean;
  config_path: string;
  config_preview: string;
  panel_dns?: NginxDNSCheck;
  sub_dns?: NginxDNSCheck;
  message: string;
}

export type InboundProtocol =
  | 'wireguard'
  | 'amneziawg'
  | 'vless'
  | 'vmess'
  | 'trojan'
  | 'shadowsocks'
  | 'hysteria2'
  | 'socks5'
  | 'http'
  | 'dokodemo'
  | 'mtproto'
  | 'l2tp_ipsec'
  | 'ikev2'
  | 'openvpn';

export interface Inbound {
  id: number;
  node_id: number;
  node_name?: string;
  node_host?: string;
  tag: string;
  remark?: string;
  protocol: InboundProtocol;
  engine: 'kernel_wg' | 'xray' | 'mtproto' | 'classic_vpn';
  listen_port: number;
  settings_json: string;
  accept_proxy_protocol?: boolean;
  total_bytes?: number;
  used_bytes?: number;
  expiry_time?: number;
  traffic_reset?: 'never' | 'daily' | 'weekly' | 'monthly' | string;
  last_reset_at?: number;
  client_count: number;
  enabled: boolean;
  created_at: string;
}

export interface ClientGroup {
  id: number;
  name: string;
  color: string;
  description: string;
  default_inbound_ids: number[];
  client_count: number;
  created_at: string;
}

export interface ClientInbound {
  id: number;
  client_id: number;
  inbound_id: number;
  inbound_tag?: string;
  inbound_protocol?: InboundProtocol;
  node_id?: number;
  node_name?: string;
  uuid?: string;
  password?: string;
  wg_public_key?: string;
  wg_ip?: string;
  flow?: string;
  config_json?: string;
  last_rx_bytes: number;
  last_tx_bytes: number;
  upload_bytes?: number;
  download_bytes?: number;
  enabled: boolean;
  created_at: string;
}

export interface ClientOnlineIP {
  ip: string;
  node_id: number;
  node_name: string;
}

export interface ClientItem {
  id: number;
  admin_id: number;
  admin_username?: string;
  inbound_id: number;
  inbound_tag?: string;
  inbound_protocol?: InboundProtocol;
  node_id?: number;
  node_name?: string;
  group_id: number | null;
  group_name?: string;
  group_color?: string;
  note: string;
  inbound_ids?: number[];
  attached_inbounds?: ClientInbound[];
  email_or_name: string;
  sub_token: string;
  config_json: string;
  traffic_limit_bytes: number;
  traffic_used_bytes: number;
  upload_bytes?: number;
  download_bytes?: number;
  last_rx_bytes: number;
  last_tx_bytes: number;
  expiry_time: string | null;
  on_hold: boolean;
  on_hold_duration_sec: number;
  first_connected_at: string | null;
  max_devices: number;
  online: boolean;
  last_online_at?: string | null;
  online_ips?: string[];
  online_device_count?: number;
  online_ip_nodes?: ClientOnlineIP[];
  last_handshake: string | null;
  flapping_count: number;
  throttled: boolean;
  enabled: boolean;
  deleted_at: string | null;
  created_at: string;
}

export interface ExportedConfigItem {
  label: string;
  host_id?: string;
  inbound_id?: number;
  inbound_tag?: string;
  protocol?: InboundProtocol | string;
  address?: string;
  port?: number;
  filename: string;
  content: string;
  share_uri?: string;
  is_remote?: boolean;
  remote_panel_name?: string;
  remote_panel_type?: string;
  remote_protocol?: string;
}

export type MigrationSourcePanel = '3xui' | 'pasarguard' | 'marzban' | 'hiddify' | 'generic';
export type MigrationConflictPolicy = 'skip' | 'merge' | 'overwrite';
export type MigrationImportMode = 'inbounds_and_clients' | 'clients_only';

export interface MigratedInboundPreview {
  source_id: string;
  tag: string;
  protocol: string;
  engine: string;
  listen_port: number;
  enabled: boolean;
  warnings?: string[];
}

export interface MigratedClientPreview {
  username: string;
  sub_token?: string;
  traffic_limit_bytes: number;
  traffic_used_bytes: number;
  expiry_time?: string | null;
  on_hold: boolean;
  on_hold_duration_sec: number;
  enabled: boolean;
  note?: string;
  inbounds: {
    source_inbound_id: string;
    source_inbound_tag: string;
    protocol: string;
    uuid?: string;
    password?: string;
  }[];
}

export interface MigrationPreviewResponse {
  preview_id: string;
  source_panel: string;
  stats: {
    inbound_count: number;
    client_count: number;
    active_client_count: number;
    orphaned_traffic_rows: number;
    total_traffic_bytes: number;
  };
  inbounds: MigratedInboundPreview[];
  sample_clients: MigratedClientPreview[];
  existing_conflicts: number;
  conflict_names: string[];
  warnings: string[];
}

export interface MigrationExecuteReport {
  inbounds_created: number;
  inbounds_skipped: number;
  clients_imported: number;
  clients_merged: number;
  clients_overwritten: number;
  clients_skipped: number;
  group_id?: number;
  group_name?: string;
  affected_node_ids: number[];
  errors: string[];
}

export interface RemoteClientBinding {
  id: number;
  client_id: number;
  node_panel_id: number;
  node_panel_name?: string;
  node_panel_type?: string;
  remote_inbound_id: string;
  remote_client_id: string;
  remote_email: string;
  share_links: string[];
  traffic_used_bytes: number;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface ClientExportResponse {
  protocol: InboundProtocol;
  security?: string;
  network?: string;
  warnings?: string[];
  configs: ExportedConfigItem[];
  remote_bindings?: RemoteClientBinding[];
  primary_uri: string;
  qr_payload: string;
  sub_url: string;
  sub_page_url?: string;
}

export interface RealityProbeResult {
  target: string;
  domain: string;
  ping_ms: number;
  reachable: boolean;
  tls13: boolean;
  h2: boolean;
  cert_issuer: string;
  san_domains: string[];
  error?: string;
}

export interface ProbeRealityResponse {
  results: RealityProbeResult[];
  source: 'node' | 'master';
  source_node_id?: number;
  source_node_name?: string;
}

export type HostSecurityMode = 'same' | 'tls' | 'none';

export interface InboundHost {
  id: string;
  inbound_id: number;
  inbound_tag?: string;
  inbound_protocol?: InboundProtocol;
  inbound_port?: number;
  node_id?: number;
  node_name?: string;
  node_host?: string;
  remark: string;
  address: string;
  port: number;
  security: HostSecurityMode;
  sni: string;
  http_host: string;
  path: string;
  fingerprint: string;
  alpn: string[];
  pinned_cert_sha256: string;
  ech_config_list: string;
  xhttp_extra_json: string;
  allow_insecure: boolean;
  enabled: boolean;
  sort_order: number;
  created_at: string;
  updated_at: string;
}

export type OutboundProtocol = 'wireguard' | 'warp' | 'vless' | 'vmess';

export interface Outbound {
  id: number;
  node_id: number;
  node_name?: string;
  node_host?: string;
  tag: string;
  protocol: OutboundProtocol;
  settings_json: string;
  enabled: boolean;
  last_ping_ms: number | null;
  last_tested_at: string | null;
  bound_inbounds_count: number;
  created_at: string;
  updated_at: string;
}

export interface ParsedOutboundResponse {
  protocol: OutboundProtocol;
  tag: string;
  settings: Record<string, unknown>;
}

export interface TestOutboundResponse {
  reachable: boolean;
  ping_ms: number;
  error?: string;
  source: 'node' | 'master';
  outbound?: Outbound;
}

export type WARPMode = 'all' | 'domains_only';
export type WhitelistMode = 'direct_bypass' | 'strict_allow_only';

export interface RoutingRule {
  id: number;
  node_id: number;
  node_name?: string;
  inbound_id: number;
  inbound_tag?: string;
  inbound_protocol?: InboundProtocol;
  inbound_engine?: 'kernel_wg' | 'xray' | 'mtproto' | 'classic_vpn';
  outbound_id: number | null;
  outbound_tag?: string;
  outbound_protocol?: OutboundProtocol | '';
  use_warp: boolean;
  warp_outbound_id: number | null;
  warp_outbound_tag?: string;
  warp_mode: WARPMode;
  warp_domains: string[];
  ip_blacklist: string[];
  ip_whitelist: string[];
  whitelist_mode: WhitelistMode;
  block_private_ips: boolean;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export type TunnelEngine = 'native' | 'backhaul' | 'rathole' | 'gost';
export type TunnelMode =
  | 'tcpmux'
  | 'tcp'
  | 'ws'
  | 'wss'
  | 'wsmux'
  | 'wssmux'
  | 'stealth'
  | 'udp'
  | 'udp_kcp'
  | 'udp_quic'
  | 'icmp'
  | 'direct'
  | 'udp_direct'
  | 'udp_reverse'
  | 'tcp_mux'
  | 'faketcp'
  | 'noise'
  | 'tls'
  | 'websocket'
  | 'relay+tcp'
  | 'relay+tls'
  | 'relay+ws'
  | 'relay+wss'
  | 'relay+mwss'
  | 'relay+kcp'
  | 'relay+quic'
  | 'relay+grpc'
  | 'relay+h2';
export type TunnelPreset = 'balanced' | 'turbo' | 'aggressive' | 'throughput';
export type TunnelProtocol = 'udp' | 'tcp' | 'both';
export type TunnelStatusState = 'up' | 'degraded' | 'down' | 'pending';

export interface TunnelConfig {
  mux_conns: number;
  obfs_tls: boolean;
  auto_host_id?: string;
  carry_tcp?: boolean;
  carry_udp?: boolean;
  preset?: TunnelPreset | string;
  connection_pool?: number;
  channel_size?: number;
  nodelay?: boolean;
  heartbeat_sec?: number;
  ws_path?: string;
  target_host?: string;
  fallback_mode?: string;
  noise_private_key?: string;
  noise_public_key?: string;
  sni?: string;
  aggressive_pool?: boolean;
}

export interface TunnelTestResponse {
  reachable: boolean;
  target_port_open: boolean;
  latency_ms: number;
  jitter_ms: number;
  packet_loss: number;
  error?: string;
  detail?: string;
  iran_error?: string;
  foreign_error?: string;
  required_ports?: string[];
  tunnel?: TunnelItem;
}

export interface TunnelItem {
  id: number;
  name: string;
  iran_node_id: number;
  iran_node_name?: string;
  iran_node_host?: string;
  foreign_node_id: number;
  foreign_node_name?: string;
  foreign_node_host?: string;
  inbound_id: number | null;
  inbound_tag?: string;
  inbound_protocol?: string;
  engine: TunnelEngine;
  mode: TunnelMode;
  protocol: TunnelProtocol;
  listen_port: number;
  target_port: number;
  transport_port: number;
  mtu: number;
  keepalive_sec: number;
  traffic_limit_bytes?: number;
  send_proxy_protocol?: boolean;
  proxy_protocol_version?: number;
  config: TunnelConfig;
  enabled: boolean;
  status: TunnelStatusState;
  latency_ms: number;
  packet_loss: number;
  rx_bytes: number;
  tx_bytes: number;
  active_conns?: number;
  last_error: string;
  iran_error?: string;
  foreign_error?: string;
  last_checked_at: string | null;
  created_at: string;
  updated_at: string;
}

export type AutoConfigProfile =
  | 'kernel_wireguard'
  | 'amneziawg'
  | 'vless_reality'
  | 'hybrid_wg_reality';

export interface DNSProbeResult {
  server: string;
  reachable: boolean;
  latency_ms: number;
}

export interface AutoConfigRecommendedInbound {
  tag: string;
  protocol: InboundProtocol;
  listen_port: number;
  mtu?: number;
  dns?: string;
  reality_sni?: string;
  reality_rtt_ms?: number;
}

export interface AutoConfigRecommendedTunnel {
  name: string;
  iran_node_id: number;
  iran_node_name: string;
  mode: TunnelMode;
  listen_port: number;
  target_port: number;
  transport_port: number;
  mtu: number;
  keepalive_sec: number;
  mux_conns: number;
  obfs_tls: boolean;
  measured_rtt_ms: number;
}

export interface AutoConfigPlan {
  desired_profile: AutoConfigProfile;
  foreign_node_id: number;
  foreign_node_name: string;
  foreign_node_host: string;
  iran_node_id: number | null;
  iran_node_name?: string;
  optimal_mtu: number;
  fastest_dns: string[];
  dns_probes: DNSProbeResult[];
  probe_source: string;
  recommended_inbounds: AutoConfigRecommendedInbound[];
  recommended_tunnel?: AutoConfigRecommendedTunnel | null;
  explanations: Record<string, string>;
}

export interface AutoConfigApplyResponse {
  inbounds: Inbound[];
  tunnel: TunnelItem | null;
  hosts: InboundHost[];
  plan: AutoConfigPlan;
}

export type NodePanelType = 'mixgate' | '3xui';
export type NodePanelAuthMode = 'bearer_token' | 'cookie_login' | 'federation_key';
export type NodePanelTLSMode = 'verify' | 'pin' | 'skip';
export type FederationPermissionLevel = 'read_only' | 'client_management' | 'full_control';
export type ThreeXUIAPIGeneration = 'auto' | 'v3_modern' | 'v2_legacy';
export type NodePanelStatus = 'online' | 'offline' | 'auth_error';

export interface NodePanel {
  id: number;
  name: string;
  panel_type: NodePanelType;
  base_url: string;
  base_path: string;
  public_host: string;
  auth_mode: NodePanelAuthMode;
  has_credentials: boolean;
  tls_mode: NodePanelTLSMode;
  pinned_sha256: string;
  permission_level: FederationPermissionLevel;
  detected_version: string;
  api_generation: ThreeXUIAPIGeneration;
  status: NodePanelStatus;
  cpu_usage: number;
  ram_usage: number;
  online_clients: number;
  inbound_count: number;
  last_error: string;
  last_seen: string | null;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface NodePanelProbeSnapshot {
  status: NodePanelStatus;
  detected_version: string;
  api_generation: ThreeXUIAPIGeneration;
  cpu_usage: number;
  ram_usage: number;
  online_clients: number;
  inbound_count: number;
  last_error: string;
}

export interface FederationKey {
  id: number;
  name: string;
  key_prefix: string;
  permission_level: FederationPermissionLevel;
  allowed_node_ids: number[];
  enabled: boolean;
  last_used_at: string | null;
  expires_at: string | null;
  created_at: string;
}

export interface UnifiedRemoteInbound {
  id: string;
  node_name?: string;
  tag: string;
  remark: string;
  protocol: string;
  port: number;
  client_count: number;
  enabled: boolean;
}

export interface UnifiedRemoteClient {
  id: string;
  client_key: string;
  inbound_id: string;
  inbound_tag: string;
  protocol: string;
  email: string;
  traffic_limit_bytes: number;
  traffic_used_bytes: number;
  expiry_time_ms: number;
  online: boolean;
  enabled: boolean;
}

export type SubTheme =
  | 'linear-dark'
  | 'swiss-light'
  | 'ios-card'
  | 'slate-emerald'
  | 'terminal-mono'
  | 'obsidian-warm';

export interface SubTemplateState {
  enabled: boolean;
  has_template: boolean;
  html: string;
  size_bytes: number;
  max_bytes: number;
}

export type SSLMode = 'none' | 'custom' | 'upload' | 'acme';

export interface SSLSettings {
  mode: SSLMode;
  cert_path: string;
  key_path: string;
  has_uploaded_cert: boolean;
  sub_cert_path: string;
  sub_key_path: string;
  has_uploaded_sub_cert: boolean;
  acme_email: string;
}

export interface SSLCertStatus {
  role: 'panel' | 'sub' | string;
  domain: string;
  source: string;
  active?: boolean;
  subject: string;
  issuer: string;
  sans: string[];
  not_before: string;
  not_after: string;
  days_left: number;
  error?: string;
}

export interface BotAPIKey {
  id: number;
  admin_id: number;
  admin_username?: string;
  name: string;
  key_prefix: string;
  scopes: string[];
  rate_limit_rpm: number;
  enabled: boolean;
  last_used_at: string | null;
  expires_at: string | null;
  created_at: string;
}

export interface WebhookItem {
  id: number;
  name: string;
  url: string;
  events: string[];
  enabled: boolean;
  last_status_code: number;
  last_error: string;
  last_triggered_at: string | null;
  created_at: string;
}

export interface NotificationLogItem {
  id: number;
  channel: 'telegram' | 'webhook' | string;
  event_type: string;
  status: 'sent' | 'failed' | string;
  summary: string;
  error_message: string;
  created_at: string;
}

export interface TelegramSettings {
  tg_enabled: boolean;
  tg_bot_token?: string;
  has_bot_token: boolean;
  tg_chat_ids: string[];
  tg_api_base_url: string;
  tg_daily_report_enabled: boolean;
  tg_daily_report_time: string;
  tg_daily_report_timezone: string;
  tg_backup_enabled: boolean;
  tg_backup_interval_hours: number;
  tg_auto_backup_enabled?: boolean;
  tg_backup_time?: string;
  tg_backup_timezone?: string;
  tg_alerts_node_status: boolean;
  tg_alerts_tunnel_status: boolean;
  tg_alerts_security_ban: boolean;
  tg_alerts_client_limits: boolean;
}

export interface ReleaseEntry {
  tag_name: string;
  name: string;
  published_at: string;
  prerelease: boolean;
  is_latest: boolean;
  is_current: boolean;
  direction: 'upgrade' | 'downgrade' | 'current' | string;
}

export interface SystemReleasesResponse {
  current_panel_version: string;
  current_xray_version: string;
  panel_releases: ReleaseEntry[];
  xray_releases: ReleaseEntry[];
  panel_error?: string;
  xray_error?: string;
  github_repo: string;
  xray_repo: string;
}

export interface OpenAPIParameter {
  name: string;
  in: 'path' | 'query' | 'header';
  required?: boolean;
  description?: string;
  schema?: Record<string, unknown>;
}

export interface OpenAPIOperation {
  tags?: string[];
  summary?: string;
  description?: string;
  operationId?: string;
  'x-scope'?: string;
  parameters?: OpenAPIParameter[];
  requestBody?: {
    required?: boolean;
    content?: Record<string, { schema?: Record<string, unknown> }>;
  };
  responses?: Record<
    string,
    {
      description?: string;
      content?: Record<string, { schema?: Record<string, unknown> }>;
    }
  >;
}

export interface OpenAPISpec {
  openapi: string;
  info: {
    title: string;
    version: string;
    summary?: string;
    description?: string;
  };
  tags?: { name: string; description?: string }[];
  paths: Record<string, Record<string, OpenAPIOperation>>;
  webhooks?: Record<string, Record<string, OpenAPIOperation>>;
  components?: {
    schemas?: Record<string, Record<string, unknown>>;
    securitySchemes?: Record<string, Record<string, unknown>>;
  };
}
