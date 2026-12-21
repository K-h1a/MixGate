import { getBasePath } from './basePath';
import type {
  Admin,
  AdminPermissions,
  AuditLog,
  AutoConfigApplyResponse,
  AutoConfigPlan,
  AutoConfigProfile,
  BotAPIKey,
  ClientExportResponse,
  ClientGroup,
  ClientItem,
  DashboardInfo,
  EnrollTokenResponse,
  FederationKey,
  FederationPermissionLevel,
  HostSecurityMode,
  Inbound,
  InboundHost,
  InboundProtocol,
  MigrationConflictPolicy,
  MigrationExecuteReport,
  MigrationImportMode,
  MigrationPreviewResponse,
  MigrationSourcePanel,
  NodePanel,
  NodePanelAuthMode,
  NodePanelProbeSnapshot,
  NodePanelTLSMode,
  NodePanelType,
  NodeServer,
  NotificationLogItem,
  OpenAPISpec,
  Outbound,
  OutboundProtocol,
  PanelSettings,
  ParsedOutboundResponse,
  ProbeRealityResponse,
  RoutingRule,
  SSLCertStatus,
  SSLMode,
  SSLSettings,
  SubTemplateState,
  SystemReleasesResponse,
  TelegramSettings,
  TestOutboundResponse,
  ThreeXUIAPIGeneration,
  TOTPSetupResponse,
  TunnelEngine,
  TunnelItem,
  TunnelMode,
  TunnelPreset,
  TunnelProtocol,
  TunnelTestResponse,
  UnifiedRemoteClient,
  UnifiedRemoteInbound,
  WARPMode,
  WebhookItem,
  WhitelistMode,
} from '../types';

let cachedCsrfToken = '';

export function setCsrfToken(token: string) {
  cachedCsrfToken = token;
}

function readCookie(name: string): string {
  const parts = document.cookie.split(';');
  for (const part of parts) {
    const [k, ...rest] = part.trim().split('=');
    if (k === name) {
      return decodeURIComponent(rest.join('='));
    }
  }
  return '';
}

function getCsrfToken(): string {
  return readCookie('mg_csrf') || cachedCsrfToken;
}

export class ApiError extends Error {
  status: number;
  totpRequired: boolean;

  constructor(message: string, status: number, totpRequired = false) {
    super(message);
    this.status = status;
    this.totpRequired = totpRequired;
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method ?? 'GET').toUpperCase();
  const headers = new Headers(init.headers ?? {});
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
    const csrf = getCsrfToken();
    if (csrf) {
      headers.set('X-CSRF-Token', csrf);
    }
  }

  const res = await fetch(`${getBasePath()}${path}`, {
    ...init,
    method,
    headers,
    credentials: 'include',
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new ApiError(
      typeof data.error === 'string' ? data.error : `Request failed (${res.status})`,
      res.status,
      Boolean(data.totp_required),
    );
  }
  return data as T;
}

export const api = {
  login: async (payload: { username: string; password: string; totp_code?: string }) => {
    const res = await request<{ admin: Admin; csrf_token: string }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    if (res.csrf_token) setCsrfToken(res.csrf_token);
    return res;
  },

  logout: () => request<{ status: string }>('/api/auth/logout', { method: 'POST' }),

  me: async () => {
    const res = await request<{ admin: Admin; csrf_token: string }>('/api/auth/me');
    if (res.csrf_token) setCsrfToken(res.csrf_token);
    return res;
  },

  changeOwnPassword: (payload: { current_password: string; new_password: string }) =>
    request<{ status: string }>('/api/auth/password', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  setupTOTP: () => request<TOTPSetupResponse>('/api/auth/totp/setup', { method: 'POST' }),

  enableTOTP: (code: string) =>
    request<{ totp_enabled: boolean }>('/api/auth/totp/enable', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),

  disableTOTP: (code: string) =>
    request<{ totp_enabled: boolean }>('/api/auth/totp/disable', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),

  listAdmins: () => request<{ admins: Admin[] }>('/api/admins'),

  createAdmin: (payload: {
    username: string;
    password: string;
    custom_path: string;
    permissions: AdminPermissions;
    traffic_limit_bytes: number;
    max_clients: number;
    expires_at: string | null;
    enabled: boolean;
  }) =>
    request<{ admin: Admin }>('/api/admins', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateAdmin: (
    id: number,
    payload: {
      username: string;
      custom_path: string;
      permissions: AdminPermissions;
      traffic_limit_bytes: number;
      max_clients: number;
      expires_at: string | null;
      enabled: boolean;
    },
  ) =>
    request<{ admin: Admin }>(`/api/admins/${id}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  resetAdminPassword: (id: number, newPassword: string) =>
    request<{ status: string }>(`/api/admins/${id}/password`, {
      method: 'POST',
      body: JSON.stringify({ new_password: newPassword }),
    }),

  deleteAdmin: (id: number) =>
    request<{ status: string }>(`/api/admins/${id}`, { method: 'DELETE' }),

  getSettings: () => request<{ settings: PanelSettings; public_ip?: string }>('/api/settings'),

  applyNginxSettings: (payload: {
    panel_domain: string;
    sub_domain: string;
    strict_domain_lock?: boolean;
    dry_run?: boolean;
  }) =>
    request<{ result: import('../types').NginxApplyResult }>('/api/settings/nginx/apply', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updatePanelPath: (panel_path: string) =>
    request<{ panel_path: string }>('/api/settings/panel-path', {
      method: 'PATCH',
      body: JSON.stringify({ panel_path }),
    }),

  updateSettings: (payload: {
    panel_domain: string;
    sub_domain: string;
    strict_domain_lock?: boolean;
    panel_port: number;
    sub_port: number;
    global_dns: string;
    panel_enabled: boolean;
    sub_theme: string;
    sub_brand_title?: string;
    sub_support_url?: string;
    sub_announcement?: string;
    sub_custom_template_enabled?: boolean;
    autoconfig_default_profile?: string;
    auto_update_agents?: boolean;
    engine_stealth_alias?: string;
    antiban_block_private?: boolean;
    antiban_block_bittorrent?: boolean;
    antiban_block_abuse_ports?: boolean;
    remark_model?: string;
    remark_preset?: string;
  }) =>
    request<{ settings: PanelSettings; public_ip?: string }>('/api/settings', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  getSubTemplate: () => request<SubTemplateState>('/api/settings/sub-template'),

  saveSubTemplateHTML: (html: string, enabled = true) =>
    request<{ status: string; enabled: boolean; sub_custom_template_enabled: boolean; size_bytes: number }>(
      '/api/settings/sub-template',
      {
        method: 'POST',
        body: JSON.stringify({ html, enabled }),
      },
    ),

  uploadSubTemplateFile: async (
    file: File,
    enabled = true,
  ): Promise<{ status: string; enabled: boolean; sub_custom_template_enabled: boolean; size_bytes: number }> => {
    const fd = new FormData();
    fd.append('file', file);
    fd.append('enabled', String(enabled));
    const headers = new Headers();
    const csrf = getCsrfToken();
    if (csrf) {
      headers.set('X-CSRF-Token', csrf);
    }
    const res = await fetch(`${getBasePath()}/api/settings/sub-template`, {
      method: 'POST',
      headers,
      body: fd,
      credentials: 'include',
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new ApiError(
        typeof data.error === 'string' ? data.error : `Template upload failed (${res.status})`,
        res.status,
      );
    }
    return data as { status: string; enabled: boolean; sub_custom_template_enabled: boolean; size_bytes: number };
  },

  deleteSubTemplate: () =>
    request<{ status: string; sub_theme: string; sub_custom_template_enabled: boolean }>(
      '/api/settings/sub-template',
      { method: 'DELETE' },
    ),

  downloadStarterSubTemplate: async (): Promise<{ blob: Blob; filename: string }> => {
    const res = await fetch(`${getBasePath()}/api/settings/sub-template/starter`, {
      method: 'GET',
      credentials: 'include',
    });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      throw new ApiError(
        typeof data.error === 'string' ? data.error : `Starter download failed (${res.status})`,
        res.status,
      );
    }
    const blob = await res.blob();
    return { blob, filename: 'mixgate-sub-starter.html' };
  },

  getSubTemplatePreviewUrl: (theme: string, lang = 'en') =>
    `${getBasePath()}/api/settings/sub-template/preview?theme=${encodeURIComponent(theme)}&lang=${encodeURIComponent(lang)}`,

  renderDraftSubTemplatePreview: async (html: string, lang = 'en'): Promise<string> => {
    const headers = new Headers({ 'Content-Type': 'application/json' });
    const csrf = getCsrfToken();
    if (csrf) {
      headers.set('X-CSRF-Token', csrf);
    }
    const res = await fetch(`${getBasePath()}/api/settings/sub-template/preview`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ theme: 'custom', html, lang }),
      credentials: 'include',
    });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      throw new ApiError(
        typeof data.error === 'string' ? data.error : `Preview render failed (${res.status})`,
        res.status,
      );
    }
    return res.text();
  },

  restartPanel: () =>
    request<{ status: string }>('/api/settings/restart-panel', {
      method: 'POST',
    }),

  healthCheck: async () => {
    const res = await fetch(`${getBasePath()}/api/health`, { credentials: 'include' });
    return res.ok;
  },

  listAuditLogs: (limit = 50, offset = 0, search = '') => {
    const qs = new URLSearchParams({ limit: String(limit), offset: String(offset) });
    if (search.trim()) qs.set('search', search.trim());
    return request<{ logs: AuditLog[]; total: number }>(`/api/audit-logs?${qs.toString()}`);
  },

  dashboardInfo: () => request<DashboardInfo>('/api/dashboard/info'),

  listNodes: () => request<{ nodes: NodeServer[]; master_version?: string }>('/api/nodes'),

  createEnrollToken: (payload: { node_name: string; target_type?: string }) =>
    request<EnrollTokenResponse>('/api/nodes/enroll-token', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateNode: (id: number, force = true) =>
    request<{ status: string; node_id: number; target_version: string }>(`/api/nodes/${id}/update`, {
      method: 'POST',
      body: JSON.stringify({ force }),
    }),

  updateAllNodes: () =>
    request<{ target_version: string; triggered: number[]; skipped: number[]; errors: Record<string, string> }>(
      '/api/nodes/update-all',
      { method: 'POST' },
    ),

  restartNodeEngine: (id: number, engine = 'all') =>
    request<{ status: string; node_id: number }>(`/api/nodes/${id}/restart-engine`, {
      method: 'POST',
      body: JSON.stringify({ engine }),
    }),

  installNodeEngine: (id: number, engine: 'backhaul' | 'rathole' | 'gost', version = 'latest') =>
    request<{ engine: string; installed: boolean; version?: string; path?: string; error?: string }>(
      `/api/nodes/${id}/engines/install`,
      {
        method: 'POST',
        body: JSON.stringify({ engine, version }),
      },
    ),

  deleteNode: (id: number) =>
    request<{ status: string }>(`/api/nodes/${id}`, { method: 'DELETE' }),

  listInbounds: (nodeId?: number) =>
    request<{ inbounds: Inbound[] }>(nodeId ? `/api/inbounds?node_id=${nodeId}` : '/api/inbounds'),

  createInbound: (payload: {
    node_id: number;
    tag: string;
    remark?: string;
    protocol: InboundProtocol;
    listen_port: number;
    settings: Record<string, unknown>;
    accept_proxy_protocol?: boolean;
    total_bytes?: number;
    expiry_time?: number;
    traffic_reset?: string;
    enabled: boolean;
  }) =>
    request<{ inbound: Inbound }>('/api/inbounds', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateInbound: (
    id: number,
    payload: {
      tag?: string;
      remark?: string;
      protocol?: InboundProtocol;
      listen_port?: number;
      settings?: Record<string, unknown>;
      accept_proxy_protocol?: boolean;
      total_bytes?: number;
      expiry_time?: number;
      traffic_reset?: string;
      enabled?: boolean;
    },
  ) =>
    request<{ inbound: Inbound }>(`/api/inbounds/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  resetInboundTraffic: (id: number) =>
    request<{ inbound: Inbound }>(`/api/inbounds/${id}/reset-traffic`, {
      method: 'POST',
    }),

  deleteInbound: (id: number) =>
    request<{ status: string }>(`/api/inbounds/${id}`, { method: 'DELETE' }),

  keygen: (payload: {
    type:
      | 'wireguard'
      | 'reality'
      | 'uuid'
      | 'mtproto'
      | 'ss2022_16'
      | 'ss2022_32'
      | 'password'
      | 'psk'
      | 'openvpn_tlscrypt'
      | 'random_port';
    decoy_domain?: string;
    bare_secret?: string;
  }) =>
    request<Record<string, unknown>>('/api/inbounds/keygen', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  probeReality: (payload: {
    node_id?: number | string;
    targets?: string[];
    xver?: number;
    timeout_ms?: number;
  }) =>
    request<ProbeRealityResponse>('/api/inbounds/probe-reality', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  listHosts: (inboundId?: number) =>
    request<{ hosts: InboundHost[] }>(inboundId ? `/api/hosts?inbound_id=${inboundId}` : '/api/hosts'),

  createHost: (payload: {
    inbound_id: number;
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
    sort_order?: number;
  }) =>
    request<{ host: InboundHost }>('/api/hosts', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateHost: (
    id: string,
    payload: {
      inbound_id?: number;
      remark?: string;
      address?: string;
      port?: number;
      security?: HostSecurityMode;
      sni?: string;
      http_host?: string;
      path?: string;
      fingerprint?: string;
      alpn?: string[];
      pinned_cert_sha256?: string;
      ech_config_list?: string;
      xhttp_extra_json?: string;
      allow_insecure?: boolean;
      enabled?: boolean;
      sort_order?: number;
    },
  ) =>
    request<{ host: InboundHost }>(`/api/hosts/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  toggleHost: (id: string) =>
    request<{ enabled: boolean }>(`/api/hosts/${id}/toggle`, { method: 'POST' }),

  deleteHost: (id: string) =>
    request<{ status: string }>(`/api/hosts/${id}`, { method: 'DELETE' }),

  reorderHosts: (payload: { inbound_id?: number; ids: string[] }) =>
    request<{ status: string }>('/api/hosts/reorder', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  listClientGroups: () => request<{ groups: ClientGroup[] }>('/api/client-groups'),

  createClientGroup: (payload: {
    name: string;
    color?: string;
    description?: string;
    default_inbound_ids?: number[];
  }) =>
    request<{ group: ClientGroup }>('/api/client-groups', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateClientGroup: (
    id: number,
    payload: {
      name?: string;
      color?: string;
      description?: string;
      default_inbound_ids?: number[];
    },
  ) =>
    request<{ group: ClientGroup }>(`/api/client-groups/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  deleteClientGroup: (id: number) =>
    request<{ status: string }>(`/api/client-groups/${id}`, { method: 'DELETE' }),

  listClients: (params?: {
    node_id?: number;
    inbound_id?: number;
    group_id?: number;
    status?: string;
    q?: string;
    search?: string;
  }) => {
    const qs = new URLSearchParams();
    if (params?.node_id) qs.set('node_id', String(params.node_id));
    if (params?.inbound_id) qs.set('inbound_id', String(params.inbound_id));
    if (params?.group_id) qs.set('group_id', String(params.group_id));
    if (params?.status) qs.set('status', params.status);
    const q = params?.q ?? params?.search;
    if (q) qs.set('q', q);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<{ clients: ClientItem[] }>(`/api/clients${suffix}`);
  },

  createClient: (payload: {
    inbound_id?: number;
    inbound_ids?: number[];
    group_id?: number | null;
    note?: string;
    email_or_name: string;
    traffic_limit_bytes: number;
    expiry_time?: string;
    on_hold: boolean;
    on_hold_duration_sec: number;
    max_devices: number;
    enabled: boolean;
  }) =>
    request<{ client: ClientItem }>('/api/clients', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateClient: (
    id: number,
    payload: {
      inbound_ids?: number[];
      group_id?: number | null;
      note?: string;
      email_or_name?: string;
      traffic_limit_bytes?: number;
      expiry_time?: string;
      on_hold?: boolean;
      on_hold_duration_sec?: number;
      max_devices?: number;
      enabled?: boolean;
    },
  ) =>
    request<{ client: ClientItem }>(`/api/clients/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  bulkClientAction: (payload: {
    action:
      | 'attach_inbounds'
      | 'detach_inbounds'
      | 'adjust_expiry'
      | 'adjust_traffic'
      | 'set_group'
      | 'enable'
      | 'disable'
      | 'reset_traffic'
      | 'delete';
    client_ids?: number[];
    group_id?: number;
    inbound_ids?: number[];
    days?: number;
    traffic_gb?: number;
    target_group_id?: number | null;
  }) =>
    request<{ action: string; affected: number; skipped: number }>('/api/clients/bulk', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  resetClientTraffic: (id: number) =>
    request<{ status: string }>(`/api/clients/${id}/reset-traffic`, { method: 'POST' }),

  toggleClient: (id: number) =>
    request<{ enabled: boolean }>(`/api/clients/${id}/toggle`, { method: 'POST' }),

  deleteClient: (id: number) =>
    request<{ status: string }>(`/api/clients/${id}`, { method: 'DELETE' }),

  exportClient: (id: number) => request<ClientExportResponse>(`/api/clients/${id}/export`),

  listOutbounds: (params?: { node_id?: number; protocol?: string }) => {
    const qs = new URLSearchParams();
    if (params?.node_id) qs.set('node_id', String(params.node_id));
    if (params?.protocol) qs.set('protocol', params.protocol);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<{ outbounds: Outbound[] }>(`/api/outbounds${suffix}`);
  },

  createOutbound: (payload: {
    node_id: number;
    tag: string;
    protocol: OutboundProtocol;
    settings: Record<string, unknown>;
    enabled: boolean;
  }) =>
    request<{ outbound: Outbound }>('/api/outbounds', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateOutbound: (
    id: number,
    payload: {
      tag?: string;
      protocol?: OutboundProtocol;
      settings?: Record<string, unknown>;
      enabled?: boolean;
    },
  ) =>
    request<{ outbound: Outbound }>(`/api/outbounds/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  deleteOutbound: (id: number) =>
    request<{ status: string }>(`/api/outbounds/${id}`, { method: 'DELETE' }),

  parseOutboundURI: (raw: string) =>
    request<ParsedOutboundResponse>('/api/outbounds/parse-uri', {
      method: 'POST',
      body: JSON.stringify({ raw }),
    }),

  registerWARP: (licenseKey?: string) =>
    request<{ settings: Record<string, unknown> }>('/api/outbounds/warp-register', {
      method: 'POST',
      body: JSON.stringify(licenseKey ? { licenseKey } : {}),
    }),

  testOutbound: (id: number) =>
    request<TestOutboundResponse>(`/api/outbounds/${id}/test`, { method: 'POST' }),

  listRoutingRules: (params?: { node_id?: number; inbound_id?: number }) => {
    const qs = new URLSearchParams();
    if (params?.node_id) qs.set('node_id', String(params.node_id));
    if (params?.inbound_id) qs.set('inbound_id', String(params.inbound_id));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<{ rules: RoutingRule[] }>(`/api/routing${suffix}`);
  },

  createRoutingRule: (payload: {
    node_id: number;
    inbound_id: number;
    outbound_id: number | null;
    use_warp: boolean;
    warp_outbound_id: number | null;
    warp_mode: WARPMode;
    warp_domains: string[];
    ip_blacklist: string[];
    ip_whitelist: string[];
    whitelist_mode: WhitelistMode;
    block_private_ips: boolean;
    enabled: boolean;
  }) =>
    request<{ rule: RoutingRule }>('/api/routing', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateRoutingRule: (
    id: number,
    payload: {
      node_id?: number;
      inbound_id?: number;
      outbound_id?: number | null;
      use_warp?: boolean;
      warp_outbound_id?: number | null;
      warp_mode?: WARPMode;
      warp_domains?: string[];
      ip_blacklist?: string[];
      ip_whitelist?: string[];
      whitelist_mode?: WhitelistMode;
      block_private_ips?: boolean;
      enabled?: boolean;
    },
  ) =>
    request<{ rule: RoutingRule }>(`/api/routing/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  deleteRoutingRule: (id: number) =>
    request<{ status: string }>(`/api/routing/${id}`, { method: 'DELETE' }),

  listTunnels: (nodeId?: number) =>
    request<{ tunnels: TunnelItem[] }>(nodeId ? `/api/tunnels?node_id=${nodeId}` : '/api/tunnels'),

  createTunnel: (payload: {
    name: string;
    iran_node_id: number;
    foreign_node_id: number;
    inbound_id?: number | null;
    engine?: TunnelEngine;
    mode: TunnelMode;
    protocol?: TunnelProtocol;
    carry_tcp?: boolean;
    carry_udp?: boolean;
    preset?: TunnelPreset;
    listen_port: number;
    target_host?: string;
    target_port: number;
    transport_port?: number;
    mtu?: number;
    keepalive_sec?: number;
    heartbeat_sec?: number;
    mux_conns?: number;
    connection_pool?: number;
    channel_size?: number;
    nodelay?: boolean;
    obfs_tls?: boolean;
    ws_path?: string;
    traffic_limit_bytes?: number;
    fallback_mode?: string;
    sni?: string;
    aggressive_pool?: boolean;
    send_proxy_protocol?: boolean;
    proxy_protocol_version?: number;
    sync_inbound_proxy_protocol?: boolean;
    enabled?: boolean;
    auto_create_host?: boolean;
  }) =>
    request<{ tunnel: TunnelItem; auto_host?: InboundHost | null }>('/api/tunnels', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateTunnel: (
    id: number,
    payload: {
      name?: string;
      iran_node_id?: number;
      foreign_node_id?: number;
      inbound_id?: number | null;
      engine?: TunnelEngine;
      mode?: TunnelMode;
      protocol?: TunnelProtocol;
      carry_tcp?: boolean;
      carry_udp?: boolean;
      preset?: TunnelPreset;
      listen_port?: number;
      target_host?: string;
      target_port?: number;
      transport_port?: number;
      mtu?: number;
      keepalive_sec?: number;
      heartbeat_sec?: number;
      mux_conns?: number;
      connection_pool?: number;
      channel_size?: number;
      nodelay?: boolean;
      obfs_tls?: boolean;
      ws_path?: string;
      traffic_limit_bytes?: number;
      fallback_mode?: string;
      sni?: string;
      aggressive_pool?: boolean;
      send_proxy_protocol?: boolean;
      proxy_protocol_version?: number;
      sync_inbound_proxy_protocol?: boolean;
      enabled?: boolean;
      auto_create_host?: boolean;
    },
  ) =>
    request<{ tunnel: TunnelItem }>(`/api/tunnels/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  toggleTunnel: (id: number) =>
    request<{ enabled: boolean }>(`/api/tunnels/${id}/toggle`, { method: 'POST' }),

  testTunnel: (id: number) =>
    request<TunnelTestResponse>(`/api/tunnels/${id}/test`, { method: 'POST' }),

  deleteTunnel: (id: number) =>
    request<{ status: string }>(`/api/tunnels/${id}`, { method: 'DELETE' }),

  autoConfigAnalyze: (payload: {
    foreign_node_id: number;
    iran_node_id?: number | null;
    desired_profile: AutoConfigProfile;
  }) =>
    request<{ plan: AutoConfigPlan }>('/api/autoconfig/analyze', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  autoConfigApply: (payload: {
    foreign_node_id: number;
    iran_node_id?: number | null;
    desired_profile: AutoConfigProfile;
    primary_port?: number;
    secondary_port?: number;
    tunnel_listen_port?: number;
    tunnel_mode?: TunnelMode;
    mtu?: number;
    dns?: string;
    reality_sni?: string;
    auto_create_host?: boolean;
  }) =>
    request<AutoConfigApplyResponse>('/api/autoconfig/apply', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  listNodePanels: () => request<{ panels: NodePanel[] }>('/api/node-panels'),

  createNodePanel: (payload: {
    name: string;
    panel_type: NodePanelType;
    base_url: string;
    base_path?: string;
    public_host?: string;
    auth_mode?: NodePanelAuthMode;
    token?: string;
    username?: string;
    password?: string;
    totp_secret?: string;
    tls_mode: NodePanelTLSMode;
    pinned_sha256?: string;
    permission_level: FederationPermissionLevel;
    api_generation?: ThreeXUIAPIGeneration;
    enabled?: boolean;
  }) =>
    request<{ panel: NodePanel }>('/api/node-panels', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateNodePanel: (
    id: number,
    payload: {
      name?: string;
      panel_type?: NodePanelType;
      base_url?: string;
      base_path?: string;
      public_host?: string;
      auth_mode?: NodePanelAuthMode;
      token?: string;
      username?: string;
      password?: string;
      totp_secret?: string;
      tls_mode?: NodePanelTLSMode;
      pinned_sha256?: string;
      permission_level?: FederationPermissionLevel;
      api_generation?: ThreeXUIAPIGeneration;
      enabled?: boolean;
    },
  ) =>
    request<{ panel: NodePanel }>(`/api/node-panels/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  deleteNodePanel: (id: number) =>
    request<{ status: string }>(`/api/node-panels/${id}`, { method: 'DELETE' }),

  testNodePanelDraft: (payload: {
    panel_type: NodePanelType;
    base_url: string;
    base_path?: string;
    public_host?: string;
    auth_mode?: NodePanelAuthMode;
    token?: string;
    username?: string;
    password?: string;
    totp_secret?: string;
    tls_mode: NodePanelTLSMode;
    pinned_sha256?: string;
    permission_level: FederationPermissionLevel;
    api_generation?: ThreeXUIAPIGeneration;
  }) =>
    request<{ ok: boolean; snapshot: NodePanelProbeSnapshot }>('/api/node-panels/test', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  testNodePanel: (id: number) =>
    request<{ ok: boolean; snapshot: NodePanelProbeSnapshot; panel?: NodePanel }>(`/api/node-panels/${id}/test`, {
      method: 'POST',
    }),

  listRemoteInbounds: (panelId: number) =>
    request<{ inbounds: UnifiedRemoteInbound[] }>(`/api/node-panels/${panelId}/inbounds`),

  listRemoteClients: (panelId: number) =>
    request<{ clients: UnifiedRemoteClient[] }>(`/api/node-panels/${panelId}/clients`),

  createRemoteClient: (
    panelId: number,
    payload: {
      inbound_id: string;
      email: string;
      traffic_limit_bytes?: number;
      expiry_time?: string;
      limit_ip?: number;
      flow?: string;
      enabled?: boolean;
      link_to_local_client_id?: number;
    },
  ) =>
    request<{ client: UnifiedRemoteClient; share_links: string[] }>(`/api/node-panels/${panelId}/clients`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  toggleRemoteClient: (panelId: number, clientKey: string, inboundId?: string) =>
    request<{ enabled: boolean }>(
      `/api/node-panels/${panelId}/clients/${encodeURIComponent(clientKey)}/toggle${inboundId ? `?inbound_id=${encodeURIComponent(inboundId)}` : ''}`,
      { method: 'POST' },
    ),

  resetRemoteClientTraffic: (panelId: number, clientKey: string, inboundId?: string, email?: string) => {
    const qs = new URLSearchParams();
    if (inboundId) qs.set('inbound_id', inboundId);
    if (email) qs.set('email', email);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<{ status: string }>(
      `/api/node-panels/${panelId}/clients/${encodeURIComponent(clientKey)}/reset-traffic${suffix}`,
      { method: 'POST' },
    );
  },

  deleteRemoteClient: (panelId: number, clientKey: string, inboundId?: string) =>
    request<{ status: string }>(
      `/api/node-panels/${panelId}/clients/${encodeURIComponent(clientKey)}${inboundId ? `?inbound_id=${encodeURIComponent(inboundId)}` : ''}`,
      { method: 'DELETE' },
    ),

  exportRemoteClient: (panelId: number, clientKey: string, inboundId?: string, email?: string) => {
    const qs = new URLSearchParams();
    if (inboundId) qs.set('inbound_id', inboundId);
    if (email) qs.set('email', email);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<{ share_links: string[]; primary_uri: string; qr_payload: string }>(
      `/api/node-panels/${panelId}/clients/${encodeURIComponent(clientKey)}/export${suffix}`,
    );
  },

  listFederationKeys: () => request<{ keys: FederationKey[] }>('/api/federation-keys'),

  createFederationKey: (payload: {
    name: string;
    permission_level: FederationPermissionLevel;
    allowed_node_ids?: number[];
    expires_at?: string;
    enabled?: boolean;
  }) =>
    request<{ key: FederationKey; raw_token: string }>('/api/federation-keys', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateFederationKey: (
    id: number,
    payload: {
      name?: string;
      permission_level?: FederationPermissionLevel;
      allowed_node_ids?: number[];
      expires_at?: string;
      enabled?: boolean;
    },
  ) =>
    request<{ key: FederationKey }>(`/api/federation-keys/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  deleteFederationKey: (id: number) =>
    request<{ status: string }>(`/api/federation-keys/${id}`, { method: 'DELETE' }),

  getSSLSettings: () =>
    request<{ ssl: SSLSettings; certificates: SSLCertStatus[] }>('/api/settings/ssl-status'),

  issueACMESSL: (payload?: {
    panel_domain?: string;
    sub_domain?: string;
    acme_email?: string;
    strict_domain_lock?: boolean;
  }) =>
    request<{
      ssl: SSLSettings;
      certificates: SSLCertStatus[];
      installed_nginx?: boolean;
      nginx_applied?: boolean;
      message?: string;
    }>('/api/settings/ssl/issue', {
      method: 'POST',
      body: JSON.stringify(payload ?? {}),
    }),

  updateSSLSettings: (payload: {
    mode: SSLMode;
    cert_path?: string;
    key_path?: string;
    sub_cert_path?: string;
    sub_key_path?: string;
    acme_email?: string;
  }) =>
    request<{ ssl: SSLSettings; certificates: SSLCertStatus[] }>('/api/settings/ssl', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  uploadSSLCert: (payload: { target: 'panel' | 'sub'; cert_pem: string; key_pem: string }) =>
    request<{ ssl: SSLSettings; certificates: SSLCertStatus[] }>('/api/settings/ssl/upload', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  listAPIKeys: () =>
    request<{ keys: BotAPIKey[]; available_scopes: string[] }>('/api/api-keys'),

  createAPIKey: (payload: {
    name: string;
    admin_id?: number;
    scopes: string[];
    rate_limit_rpm?: number;
    expires_at?: string;
    enabled?: boolean;
  }) =>
    request<{ key: BotAPIKey; raw_key: string }>('/api/api-keys', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateAPIKey: (
    id: number,
    payload: {
      name?: string;
      scopes?: string[];
      rate_limit_rpm?: number;
      expires_at?: string;
      enabled?: boolean;
    },
  ) =>
    request<{ key: BotAPIKey }>(`/api/api-keys/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  deleteAPIKey: (id: number) =>
    request<{ status: string }>(`/api/api-keys/${id}`, { method: 'DELETE' }),

  listWebhooks: () =>
    request<{ webhooks: WebhookItem[]; available_events: string[] }>('/api/webhooks'),

  createWebhook: (payload: {
    name: string;
    url: string;
    secret?: string;
    events: string[];
    enabled?: boolean;
  }) =>
    request<{ webhook: WebhookItem; raw_secret: string }>('/api/webhooks', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateWebhook: (
    id: number,
    payload: {
      name?: string;
      url?: string;
      secret?: string;
      events?: string[];
      enabled?: boolean;
    },
  ) =>
    request<{ webhook: WebhookItem }>(`/api/webhooks/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  deleteWebhook: (id: number) =>
    request<{ status: string }>(`/api/webhooks/${id}`, { method: 'DELETE' }),

  testWebhook: (id: number) =>
    request<{ status: string; status_code: number }>(`/api/webhooks/${id}/test`, {
      method: 'POST',
    }),

  getTelegramSettings: () =>
    request<{ telegram: TelegramSettings; logs: NotificationLogItem[] }>('/api/settings/telegram'),

  updateTelegramSettings: (payload: TelegramSettings) =>
    request<{ telegram: TelegramSettings; logs: NotificationLogItem[] }>('/api/settings/telegram', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  testTelegramReport: () =>
    request<{ status: string }>('/api/settings/telegram/test-report', { method: 'POST' }),

  sendTelegramBackup: () =>
    request<{ status: string }>('/api/settings/telegram/backup-now', { method: 'POST' }),

  getSystemReleases: (refresh = false) =>
    request<SystemReleasesResponse>(`/api/system/releases${refresh ? '?refresh=true' : ''}`),

  changePanelVersion: (version: string) =>
    request<{ status: string; direction: string; target_version: string; synced_agents?: number[] }>(
      '/api/system/panel-version',
      {
        method: 'POST',
        body: JSON.stringify({ version }),
      },
    ),

  setNodeXrayVersion: (id: number, version: string) =>
    request<{ status: string; node_id: number; target_version: string }>(`/api/nodes/${id}/xray-version`, {
      method: 'POST',
      body: JSON.stringify({ version }),
    }),

  setAllNodesXrayVersion: (version: string) =>
    request<{ status: string; target_version: string; triggered: number[]; skipped: number[]; errors: Record<string, string> }>(
      '/api/nodes/xray-version-all',
      {
        method: 'POST',
        body: JSON.stringify({ version }),
      },
    ),

  listNotifications: (channel = '', limit = 50) => {
    const qs = new URLSearchParams({ limit: String(limit) });
    if (channel) qs.set('channel', channel);
    return request<{ logs: NotificationLogItem[] }>(`/api/settings/notifications?${qs.toString()}`);
  },

  getBackupInfo: () => request<{ has_passphrase: boolean }>('/api/settings/backup'),

  updateBackupPassphrase: (passphrase: string) =>
    request<{ has_passphrase: boolean }>('/api/settings/backup/passphrase', {
      method: 'PUT',
      body: JSON.stringify({ passphrase }),
    }),

  downloadBackupBlob: async (passphrase?: string): Promise<{ blob: Blob; filename: string; sha256: string }> => {
    const headers = new Headers();
    if (passphrase) {
      headers.set('X-Backup-Passphrase', passphrase);
    }
    const res = await fetch(`${getBasePath()}/api/settings/backup/download`, {
      method: 'GET',
      headers,
      credentials: 'include',
    });
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      throw new ApiError(
        typeof errData.error === 'string' ? errData.error : `Backup download failed (${res.status})`,
        res.status,
      );
    }
    const disp = res.headers.get('Content-Disposition') || '';
    const match = /filename="?([^"]+)"?/i.exec(disp);
    const filename = match ? match[1] : `mixgate-${Date.now()}.mgbak`;
    const sha256 = res.headers.get('X-Backup-SHA256') || '';
    const blob = await res.blob();
    return { blob, filename, sha256 };
  },

  restoreBackupFile: async (file: File, passphrase?: string): Promise<{ status: string }> => {
    const fd = new FormData();
    fd.append('file', file);
    if (passphrase) {
      fd.append('passphrase', passphrase);
    }
    const headers = new Headers();
    const csrf = getCsrfToken();
    if (csrf) {
      headers.set('X-CSRF-Token', csrf);
    }
    const res = await fetch(`${getBasePath()}/api/settings/backup/restore`, {
      method: 'POST',
      headers,
      body: fd,
      credentials: 'include',
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new ApiError(
        typeof data.error === 'string' ? data.error : `Restore failed (${res.status})`,
        res.status,
      );
    }
    return data as { status: string };
  },

  migrationPreviewFile: async (
    sourcePanel: MigrationSourcePanel,
    file: File,
  ): Promise<MigrationPreviewResponse> => {
    const fd = new FormData();
    fd.append('source_panel', sourcePanel);
    fd.append('file', file);
    const headers = new Headers();
    const csrf = getCsrfToken();
    if (csrf) {
      headers.set('X-CSRF-Token', csrf);
    }
    const res = await fetch(`${getBasePath()}/api/migration/preview`, {
      method: 'POST',
      headers,
      body: fd,
      credentials: 'include',
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new ApiError(
        typeof data.error === 'string' ? data.error : `Preview failed (${res.status})`,
        res.status,
      );
    }
    return data as MigrationPreviewResponse;
  },

  migrationPreviewLive: (payload: {
    source_panel: MigrationSourcePanel;
    node_panel_id?: number;
    base_url?: string;
    base_path?: string;
    auth_mode?: string;
    token?: string;
    username?: string;
    password?: string;
    totp_secret?: string;
    insecure_tls?: boolean;
    raw_content?: string;
  }) =>
    request<MigrationPreviewResponse>('/api/migration/preview', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  migrationExecute: (payload: {
    preview_id: string;
    target_node_ids?: number[];
    import_mode: MigrationImportMode;
    target_inbound_ids?: number[];
    conflict_policy: MigrationConflictPolicy;
    group_id?: number | null;
    create_group_name?: string;
  }) =>
    request<{ report: MigrationExecuteReport }>('/api/migration/execute', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getOpenAPISpec: () => request<OpenAPISpec>('/api/openapi.json'),
};
