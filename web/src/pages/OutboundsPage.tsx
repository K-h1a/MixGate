import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  Cloud,
  Download,
  Globe,
  Pencil,
  Plus,
  RefreshCw,
  Server,
  Shield,
  Sparkles,
  Trash2,
  Zap,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { useI18n } from '../i18n/I18nContext';
import { cn } from '../lib/utils';
import type { Admin, Outbound, OutboundProtocol } from '../types';
import { Badge, Button, Card, Input, Modal } from '../components/ui/Primitives';
import { Select, type SelectOption } from '../components/ui/Select';
import { MultiSelect } from '../components/ui/MultiSelect';
import { SegmentedControl, Switch } from '../components/ui/Controls';

interface OutboundsPageProps {
  currentAdmin: Admin;
}

const PROTOCOL_FILTERS: Array<{ value: string; label: string }> = [
  { value: 'all', label: 'All' },
  { value: 'wireguard', label: 'WireGuard' },
  { value: 'warp', label: 'WARP' },
  { value: 'vless', label: 'VLESS' },
  { value: 'vmess', label: 'VMess' },
];

const VLESS_TRANSPORTS: SelectOption[] = [
  { value: 'raw', label: 'RAW / TCP' },
  { value: 'xhttp', label: 'XHTTP' },
  { value: 'ws', label: 'WebSocket (WS)' },
  { value: 'grpc', label: 'gRPC' },
  { value: 'httpupgrade', label: 'HTTPUpgrade' },
];

const VMESS_TRANSPORTS: SelectOption[] = [
  { value: 'raw', label: 'RAW / TCP' },
  { value: 'ws', label: 'WebSocket (WS)' },
  { value: 'grpc', label: 'gRPC' },
  { value: 'httpupgrade', label: 'HTTPUpgrade' },
];

const VMESS_SECURITIES: SelectOption[] = [
  { value: 'auto', label: 'auto' },
  { value: 'aes-128-gcm', label: 'aes-128-gcm' },
  { value: 'chacha20-poly1305', label: 'chacha20-poly1305' },
  { value: 'none', label: 'none' },
];

const VLESS_SECURITIES: SelectOption[] = [
  { value: 'none', label: 'None' },
  { value: 'tls', label: 'TLS' },
  { value: 'reality', label: 'Reality' },
];

const FINGERPRINT_OPTIONS: SelectOption[] = [
  { value: '', label: 'Default' },
  { value: 'chrome', label: 'chrome' },
  { value: 'firefox', label: 'firefox' },
  { value: 'safari', label: 'safari' },
  { value: 'ios', label: 'ios' },
  { value: 'android', label: 'android' },
  { value: 'edge', label: 'edge' },
  { value: 'random', label: 'random' },
  { value: 'randomized', label: 'randomized' },
];

const ALPN_OPTIONS = [
  { value: 'h2', label: 'h2' },
  { value: 'http/1.1', label: 'http/1.1' },
  { value: 'h3', label: 'h3' },
];

const FLOW_OPTIONS: SelectOption[] = [
  { value: '', label: 'None' },
  { value: 'xtls-rprx-vision', label: 'xtls-rprx-vision' },
  { value: 'xtls-rprx-vision-udp443', label: 'xtls-rprx-vision-udp443' },
];

function parseOutboundEndpointDisplay(ob: Outbound): string {
  try {
    const parsed = JSON.parse(ob.settings_json || '{}') as Record<string, unknown>;
    if (ob.protocol === 'wireguard' || ob.protocol === 'warp') {
      return String(parsed.endpoint || 'engage.cloudflareclient.com:2408');
    }
    const addr = String(parsed.address || '');
    const port = parsed.port ? String(parsed.port) : '';
    return addr && port ? `${addr}:${port}` : addr || '--';
  } catch {
    return '--';
  }
}

function protocolBadgeTone(proto: OutboundProtocol): 'emerald' | 'amber' | 'neutral' {
  if (proto === 'warp') return 'amber';
  if (proto === 'wireguard') return 'emerald';
  return 'neutral';
}

interface OutboundFormState {
  nodeId: string;
  tag: string;
  protocol: OutboundProtocol;
  enabled: boolean;
  secretKey: string;
  publicKey: string;
  presharedKey: string;
  endpoint: string;
  localAddresses: string;
  mtu: string;
  reserved: string;
  workers: string;
  licenseKey: string;
  address: string;
  port: string;
  uuid: string;
  flow: string;
  encryption: string;
  alterId: string;
  vmessSecurity: string;
  transport: string;
  path: string;
  host: string;
  serviceName: string;
  mode: string;
  security: string;
  vmessTls: boolean;
  sni: string;
  fingerprint: string;
  alpn: string[];
  realityPublicKey: string;
  shortId: string;
  spiderX: string;
  allowInsecure: boolean;
}

function defaultFormState(defaultNodeId: string): OutboundFormState {
  return {
    nodeId: defaultNodeId,
    tag: '',
    protocol: 'warp',
    enabled: true,
    secretKey: '',
    publicKey: 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=',
    presharedKey: '',
    endpoint: 'engage.cloudflareclient.com:2408',
    localAddresses: '172.16.0.2/32',
    mtu: '1280',
    reserved: '0, 0, 0',
    workers: '0',
    licenseKey: '',
    address: '',
    port: '443',
    uuid: '',
    flow: '',
    encryption: 'none',
    alterId: '0',
    vmessSecurity: 'auto',
    transport: 'raw',
    path: '/',
    host: '',
    serviceName: '',
    mode: 'auto',
    security: 'tls',
    vmessTls: true,
    sni: '',
    fingerprint: 'chrome',
    alpn: [],
    realityPublicKey: '',
    shortId: '',
    spiderX: '',
    allowInsecure: false,
  };
}

function hydrateFormFromSettings(
  base: OutboundFormState,
  protocol: OutboundProtocol,
  settings: Record<string, unknown>,
): OutboundFormState {
  const next: OutboundFormState = { ...base, protocol };
  if (protocol === 'wireguard' || protocol === 'warp') {
    next.secretKey = String(settings.secretKey ?? '');
    next.publicKey = String(
      settings.publicKey ?? (protocol === 'warp' ? 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=' : ''),
    );
    next.presharedKey = String(settings.presharedKey ?? '');
    next.endpoint = String(
      settings.endpoint ?? (protocol === 'warp' ? 'engage.cloudflareclient.com:2408' : ''),
    );
    const addrs = Array.isArray(settings.localAddresses)
      ? settings.localAddresses.map((x) => String(x)).join(', ')
      : '';
    next.localAddresses = addrs || (protocol === 'warp' ? '172.16.0.2/32' : '10.0.0.2/32');
    next.mtu = String(settings.mtu ?? 1280);
    const res = Array.isArray(settings.reserved)
      ? settings.reserved.map((x) => String(x)).join(', ')
      : '';
    next.reserved = res || (protocol === 'warp' ? '0, 0, 0' : '');
    next.workers = String(settings.workers ?? 0);
    next.licenseKey = String(settings.licenseKey ?? '');
  } else if (protocol === 'vless') {
    next.address = String(settings.address ?? '');
    next.port = String(settings.port ?? 443);
    next.uuid = String(settings.uuid ?? '');
    next.flow = String(settings.flow ?? '');
    next.encryption = String(settings.encryption ?? 'none');
    next.transport = String(settings.transport ?? 'raw');
    next.path = String(settings.path ?? '');
    next.host = String(settings.host ?? '');
    next.serviceName = String(settings.serviceName ?? '');
    next.mode = String(settings.mode ?? 'auto');
    next.security = String(settings.security ?? 'none');
    next.sni = String(settings.sni ?? '');
    next.fingerprint = String(settings.fingerprint ?? '');
    next.alpn = Array.isArray(settings.alpn) ? settings.alpn.map((x) => String(x)) : [];
    next.realityPublicKey = String(settings.publicKey ?? '');
    next.shortId = String(settings.shortId ?? '');
    next.spiderX = String(settings.spiderX ?? '');
    next.allowInsecure = Boolean(settings.allowInsecure);
  } else if (protocol === 'vmess') {
    next.address = String(settings.address ?? '');
    next.port = String(settings.port ?? 443);
    next.uuid = String(settings.uuid ?? '');
    next.alterId = String(settings.alterId ?? 0);
    next.vmessSecurity = String(settings.security ?? 'auto');
    next.transport = String(settings.transport ?? 'raw');
    next.path = String(settings.path ?? '');
    next.host = String(settings.host ?? '');
    next.serviceName = String(settings.serviceName ?? '');
    next.vmessTls = Boolean(settings.tls);
    next.sni = String(settings.sni ?? '');
    next.fingerprint = String(settings.fingerprint ?? '');
    next.alpn = Array.isArray(settings.alpn) ? settings.alpn.map((x) => String(x)) : [];
    next.allowInsecure = Boolean(settings.allowInsecure);
  }
  return next;
}

function buildSettingsPayload(form: OutboundFormState): Record<string, unknown> {
  const splitCSV = (raw: string) =>
    raw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

  const parseReserved = (raw: string): number[] => {
    const parts = splitCSV(raw.replace(/[\[\]]/g, ''));
    if (parts.length === 0) return [];
    return parts.map((p) => Number.parseInt(p, 10)).filter((n) => !Number.isNaN(n));
  };

  if (form.protocol === 'wireguard') {
    const reserved = parseReserved(form.reserved);
    return {
      secretKey: form.secretKey.trim(),
      publicKey: form.publicKey.trim(),
      presharedKey: form.presharedKey.trim(),
      endpoint: form.endpoint.trim(),
      localAddresses: splitCSV(form.localAddresses),
      mtu: Number.parseInt(form.mtu, 10) || 1280,
      ...(reserved.length > 0 ? { reserved } : {}),
      workers: Number.parseInt(form.workers, 10) || 0,
    };
  }

  if (form.protocol === 'warp') {
    const reserved = parseReserved(form.reserved);
    return {
      secretKey: form.secretKey.trim(),
      publicKey: form.publicKey.trim() || 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=',
      endpoint: form.endpoint.trim() || 'engage.cloudflareclient.com:2408',
      localAddresses: splitCSV(form.localAddresses),
      reserved: reserved.length === 3 ? reserved : [0, 0, 0],
      mtu: Number.parseInt(form.mtu, 10) || 1280,
      licenseKey: form.licenseKey.trim(),
    };
  }

  if (form.protocol === 'vless') {
    return {
      address: form.address.trim(),
      port: Number.parseInt(form.port, 10) || 443,
      uuid: form.uuid.trim(),
      flow: form.flow.trim(),
      encryption: form.encryption.trim() || 'none',
      transport: form.transport,
      path: form.path.trim(),
      host: form.host.trim(),
      serviceName: form.serviceName.trim(),
      mode: form.mode.trim(),
      security: form.security,
      sni: form.sni.trim(),
      fingerprint: form.fingerprint.trim(),
      alpn: form.alpn,
      publicKey: form.realityPublicKey.trim(),
      shortId: form.shortId.trim(),
      spiderX: form.spiderX.trim(),
      allowInsecure: form.allowInsecure,
    };
  }

  return {
    address: form.address.trim(),
    port: Number.parseInt(form.port, 10) || 443,
    uuid: form.uuid.trim(),
    alterId: Number.parseInt(form.alterId, 10) || 0,
    security: form.vmessSecurity,
    transport: form.transport,
    path: form.path.trim(),
    host: form.host.trim(),
    serviceName: form.serviceName.trim(),
    tls: form.vmessTls,
    sni: form.sni.trim(),
    fingerprint: form.fingerprint.trim(),
    alpn: form.alpn,
    allowInsecure: form.allowInsecure,
  };
}

export function OutboundsPage({ currentAdmin }: OutboundsPageProps) {
  const { t } = useI18n();
  const queryClient = useQueryClient();

  const [nodeFilter, setNodeFilter] = useState<string>('all');
  const [protocolFilter, setProtocolFilter] = useState<string>('all');
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<Outbound | null>(null);
  const [form, setForm] = useState<OutboundFormState>(() => defaultFormState(''));
  const [importText, setImportText] = useState('');
  const [importNotice, setImportNotice] = useState('');
  const [formError, setFormError] = useState('');
  const [testingIds, setTestingIds] = useState<Record<number, boolean>>({});
  const [testMessages, setTestMessages] = useState<Record<number, { ok: boolean; text: string }>>({});

  const canMutate = currentAdmin.role === 'super_admin' || Boolean(currentAdmin.permissions.can_manage_outbounds);

  const nodesQuery = useQuery({
    queryKey: ['nodes'],
    queryFn: api.listNodes,
  });

  const outboundsQuery = useQuery({
    queryKey: ['outbounds', nodeFilter, protocolFilter],
    queryFn: () =>
      api.listOutbounds({
        node_id: nodeFilter !== 'all' ? Number(nodeFilter) : undefined,
        protocol: protocolFilter !== 'all' ? protocolFilter : undefined,
      }),
  });

  const nodes = nodesQuery.data?.nodes ?? [];
  const outbounds = outboundsQuery.data?.outbounds ?? [];

  const nodeOptions = useMemo<SelectOption[]>(
    () => [
      { value: 'all', label: t.outbounds.allNodes },
      ...nodes.map((n) => ({
        value: String(n.id),
        label: n.name,
        description: n.host,
      })),
    ],
    [nodes, t.outbounds.allNodes],
  );

  const modalNodeOptions = useMemo<SelectOption[]>(
    () =>
      nodes.map((n) => ({
        value: String(n.id),
        label: n.name,
        description: n.host,
      })),
    [nodes],
  );

  const saveMutation = useMutation({
    mutationFn: async () => {
      const settings = buildSettingsPayload(form);
      if (editing) {
        return api.updateOutbound(editing.id, {
          tag: form.tag.trim(),
          protocol: form.protocol,
          settings,
          enabled: form.enabled,
        });
      }
      return api.createOutbound({
        node_id: Number(form.nodeId),
        tag: form.tag.trim(),
        protocol: form.protocol,
        settings,
        enabled: form.enabled,
      });
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['outbounds'] });
      setModalOpen(false);
      setEditing(null);
      setFormError('');
    },
    onError: (err) => {
      setFormError(err instanceof ApiError ? err.message : 'Failed to save outbound');
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: number) => api.deleteOutbound(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['outbounds'] });
      queryClient.invalidateQueries({ queryKey: ['routing'] });
    },
  });

  const parseMutation = useMutation({
    mutationFn: (raw: string) => api.parseOutboundURI(raw),
    onSuccess: (res) => {
      setForm((prev) => {
        const hydrated = hydrateFormFromSettings(prev, res.protocol, res.settings);
        return {
          ...hydrated,
          tag: prev.tag.trim() ? prev.tag : res.tag,
        };
      });
      setImportNotice(t.outbounds.importSuccess);
      setFormError('');
    },
    onError: (err) => {
      setFormError(err instanceof ApiError ? err.message : 'Failed to parse input');
      setImportNotice('');
    },
  });

  const warpRegisterMutation = useMutation({
    mutationFn: () => api.registerWARP(form.licenseKey.trim() || undefined),
    onSuccess: (res) => {
      setForm((prev) => {
        const hydrated = hydrateFormFromSettings(prev, 'warp', res.settings);
        return {
          ...hydrated,
          tag: prev.tag.trim() ? prev.tag : 'cf-warp',
        };
      });
      setImportNotice(t.outbounds.warpGenerated);
      setFormError('');
    },
    onError: (err) => {
      setFormError(err instanceof ApiError ? err.message : 'WARP registration failed');
      setImportNotice('');
    },
  });

  const handleTestOutbound = async (ob: Outbound) => {
    setTestingIds((prev) => ({ ...prev, [ob.id]: true }));
    try {
      const res = await api.testOutbound(ob.id);
      setTestMessages((prev) => ({
        ...prev,
        [ob.id]: {
          ok: res.reachable,
          text: res.reachable
            ? `${res.ping_ms} ms (${res.source})`
            : res.error || t.outbounds.unreachable,
        },
      }));
      queryClient.invalidateQueries({ queryKey: ['outbounds'] });
    } catch (err) {
      setTestMessages((prev) => ({
        ...prev,
        [ob.id]: {
          ok: false,
          text: err instanceof ApiError ? err.message : t.outbounds.unreachable,
        },
      }));
    } finally {
      setTestingIds((prev) => ({ ...prev, [ob.id]: false }));
    }
  };

  const openCreateModal = () => {
    const defaultNode =
      nodeFilter !== 'all' ? nodeFilter : nodes.length > 0 ? String(nodes[0].id) : '';
    setEditing(null);
    setForm(defaultFormState(defaultNode));
    setImportText('');
    setImportNotice('');
    setFormError('');
    setModalOpen(true);
  };

  const openEditModal = (ob: Outbound) => {
    let settings: Record<string, unknown> = {};
    try {
      settings = JSON.parse(ob.settings_json || '{}') as Record<string, unknown>;
    } catch {
      settings = {};
    }
    const base = defaultFormState(String(ob.node_id));
    const hydrated = hydrateFormFromSettings(base, ob.protocol, settings);
    hydrated.tag = ob.tag;
    hydrated.enabled = ob.enabled;
    setEditing(ob);
    setForm(hydrated);
    setImportText('');
    setImportNotice('');
    setFormError('');
    setModalOpen(true);
  };

  const handleProtocolSwitch = (nextProto: OutboundProtocol) => {
    setForm((prev) => {
      const next = { ...prev, protocol: nextProto };
      if (nextProto === 'warp') {
        if (!next.publicKey) next.publicKey = 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=';
        if (!next.endpoint) next.endpoint = 'engage.cloudflareclient.com:2408';
        if (!next.localAddresses) next.localAddresses = '172.16.0.2/32';
        if (!next.reserved) next.reserved = '0, 0, 0';
      } else if (nextProto === 'wireguard') {
        if (next.endpoint === 'engage.cloudflareclient.com:2408') next.endpoint = '';
        if (next.publicKey === 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=') next.publicKey = '';
      }
      return next;
    });
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-lg font-semibold text-ink">{t.outbounds.title}</h1>
          <p className="mt-0.5 text-xs text-inkMuted">{t.outbounds.subtitle}</p>
        </div>
        <div className="flex items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            onClick={() => queryClient.invalidateQueries({ queryKey: ['outbounds'] })}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            {t.refresh}
          </Button>
          {canMutate && (
            <Button size="sm" onClick={openCreateModal} disabled={nodes.length === 0}>
              <Plus className="h-3.5 w-3.5" />
              {t.outbounds.addOutbound}
            </Button>
          )}
        </div>
      </div>

      <Card className="p-3.5">
        <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
          <div className="w-full md:w-64">
            <Select
              value={nodeFilter}
              onChange={setNodeFilter}
              options={nodeOptions}
              placeholder={t.outbounds.allNodes}
            />
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {PROTOCOL_FILTERS.map((pf) => {
              const active = protocolFilter === pf.value;
              return (
                <button
                  key={pf.value}
                  type="button"
                  onClick={() => setProtocolFilter(pf.value)}
                  className={cn(
                    'rounded-md border px-2.5 py-1 text-xs font-medium transition-colors',
                    active
                      ? 'border-accent bg-accent text-white'
                      : 'border-hairline bg-subtle text-inkSecondary hover:border-hairlineHover hover:text-ink',
                  )}
                >
                  {pf.value === 'all' ? t.all : pf.label}
                </button>
              );
            })}
          </div>
        </div>
      </Card>

      {outboundsQuery.isLoading ? (
        <Card className="p-8 text-center text-xs text-inkMuted">{t.loading}</Card>
      ) : outbounds.length === 0 ? (
        <Card className="p-10 text-center">
          <Globe className="mx-auto mb-2.5 h-8 w-8 text-inkMuted/60" />
          <p className="text-sm text-inkSecondary">{t.outbounds.empty}</p>
        </Card>
      ) : (
        <div className="grid grid-cols-1 gap-3.5 lg:grid-cols-2">
          {outbounds.map((ob) => {
            const endpointStr = parseOutboundEndpointDisplay(ob);
            const isTesting = Boolean(testingIds[ob.id]);
            const testMsg = testMessages[ob.id];
            const isUnused = ob.bound_inbounds_count === 0;
            return (
              <Card key={ob.id} className="flex flex-col justify-between gap-3.5 p-4">
                <div className="space-y-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="truncate font-mono text-sm font-semibold text-ink">
                          {ob.tag}
                        </span>
                        <Badge tone={protocolBadgeTone(ob.protocol)}>
                          {ob.protocol === 'warp' ? (
                            <Cloud className="h-3 w-3" />
                          ) : (
                            <Shield className="h-3 w-3" />
                          )}
                          {ob.protocol.toUpperCase()}
                        </Badge>
                        {!ob.enabled && <Badge tone="rose">{t.disabled}</Badge>}
                      </div>
                      <div className="mt-1 flex items-center gap-1.5 text-xs text-inkMuted">
                        <Server className="h-3 w-3 shrink-0" />
                        <span className="truncate">{ob.node_name || `#${ob.node_id}`}</span>
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-1.5">
                      {isUnused ? (
                        <Badge tone="neutral">{t.outbounds.unusedBadge}</Badge>
                      ) : (
                        <Badge tone="emerald">
                          {ob.bound_inbounds_count} {t.outbounds.boundCount}
                        </Badge>
                      )}
                    </div>
                  </div>

                  <div className="grid grid-cols-1 gap-2 rounded-lg border border-hairline bg-panel px-3 py-2.5 sm:grid-cols-2">
                    <div className="min-w-0">
                      <div className="text-[10px] uppercase tracking-wider text-inkMuted">
                        {t.outbounds.endpoint}
                      </div>
                      <div dir="ltr" className="mt-0.5 truncate font-mono text-xs text-ink">
                        {endpointStr}
                      </div>
                    </div>
                    <div className="min-w-0">
                      <div className="text-[10px] uppercase tracking-wider text-inkMuted">
                        {t.status}
                      </div>
                      <div className="mt-0.5 flex items-center gap-1.5">
                        {testMsg ? (
                          <Badge tone={testMsg.ok ? 'emerald' : 'rose'}>
                            <Activity className="h-3 w-3" />
                            <span dir="ltr">{testMsg.text}</span>
                          </Badge>
                        ) : ob.last_ping_ms !== null && ob.last_ping_ms !== undefined ? (
                          <Badge tone="emerald">
                            <Activity className="h-3 w-3" />
                            <span dir="ltr">{ob.last_ping_ms} ms</span>
                          </Badge>
                        ) : (
                          <span className="text-xs text-inkMuted">{t.outbounds.notTested}</span>
                        )}
                      </div>
                    </div>
                  </div>
                </div>

                <div className="flex items-center justify-end gap-2 border-t border-hairline pt-3">
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={isTesting}
                    onClick={() => handleTestOutbound(ob)}
                  >
                    <Zap className={cn('h-3.5 w-3.5', isTesting && 'animate-pulse')} />
                    {isTesting ? t.outbounds.testing : t.outbounds.testBtn}
                  </Button>
                  {canMutate && (
                    <>
                      <Button variant="secondary" size="sm" onClick={() => openEditModal(ob)}>
                        <Pencil className="h-3.5 w-3.5" />
                        {t.edit}
                      </Button>
                      <Button
                        variant="danger"
                        size="sm"
                        onClick={() => {
                          if (window.confirm(t.outbounds.deleteConfirm)) {
                            deleteMutation.mutate(ob.id);
                          }
                        }}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </>
                  )}
                </div>
              </Card>
            );
          })}
        </div>
      )}

      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        size="lg"
        title={editing ? t.outbounds.editOutbound : t.outbounds.addOutbound}
        footer={
          <>
            <Button variant="secondary" size="sm" onClick={() => setModalOpen(false)}>
              {t.cancel}
            </Button>
            <Button
              size="sm"
              disabled={saveMutation.isPending || !form.tag.trim() || !form.nodeId}
              onClick={() => saveMutation.mutate()}
            >
              {editing ? t.saveChanges : t.create}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <div className="rounded-lg border border-hairline bg-panel p-3">
            <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-ink">
              <Download className="h-3.5 w-3.5 text-accent" />
              <span>{t.outbounds.quickImportTitle}</span>
            </div>
            <div className="flex flex-col gap-2 sm:flex-row">
              <textarea
                dir="ltr"
                rows={2}
                value={importText}
                onChange={(e) => setImportText(e.target.value)}
                placeholder={t.outbounds.quickImportPlaceholder}
                className="w-full rounded-md border border-hairline bg-subtle px-3 py-1.5 font-mono text-xs text-ink placeholder:text-inkMuted focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent/30"
              />
              <Button
                variant="secondary"
                size="sm"
                className="shrink-0 sm:self-start"
                disabled={!importText.trim() || parseMutation.isPending}
                onClick={() => parseMutation.mutate(importText)}
              >
                {parseMutation.isPending ? t.outbounds.importing : t.outbounds.importBtn}
              </Button>
            </div>
            {importNotice && (
              <p className="mt-1.5 text-[11px] font-medium text-emerald-500">{importNotice}</p>
            )}
          </div>

          {formError && (
            <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-500">
              {formError}
            </div>
          )}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.node}</label>
              <Select
                value={form.nodeId}
                onChange={(v) => setForm((prev) => ({ ...prev, nodeId: v }))}
                options={modalNodeOptions}
                disabled={Boolean(editing)}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.outbounds.tag}
              </label>
              <Input
                dir="ltr"
                value={form.tag}
                onChange={(e) => setForm((prev) => ({ ...prev, tag: e.target.value }))}
                placeholder="cf-warp-de"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.protocol}
              </label>
              <SegmentedControl
                value={form.protocol}
                onChange={(v) => handleProtocolSwitch(v as OutboundProtocol)}
                options={[
                  { value: 'warp', label: 'Cloudflare WARP' },
                  { value: 'wireguard', label: 'WireGuard' },
                  { value: 'vless', label: 'VLESS' },
                  { value: 'vmess', label: 'VMess' },
                ]}
              />
            </div>
            <div className="pt-4">
              <Switch
                checked={form.enabled}
                onChange={(checked) => setForm((prev) => ({ ...prev, enabled: checked }))}
                label={t.enabled}
              />
            </div>
          </div>

          {form.protocol === 'warp' && (
            <div className="space-y-3 rounded-lg border border-amber-500/25 bg-amber-500/5 p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-ink">
                  <Cloud className="h-4 w-4 text-amber-500" />
                  <span>Cloudflare WARP WireGuard</span>
                </div>
                <Button
                  size="sm"
                  disabled={warpRegisterMutation.isPending}
                  onClick={() => warpRegisterMutation.mutate()}
                >
                  <Sparkles className="h-3.5 w-3.5" />
                  {warpRegisterMutation.isPending
                    ? t.outbounds.generatingWarp
                    : t.outbounds.autoGenerateWarp}
                </Button>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.secretKey}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.secretKey}
                    onChange={(e) => setForm((prev) => ({ ...prev, secretKey: e.target.value }))}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.publicKey}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.publicKey}
                    onChange={(e) => setForm((prev) => ({ ...prev, publicKey: e.target.value }))}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.endpoint}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.endpoint}
                    onChange={(e) => setForm((prev) => ({ ...prev, endpoint: e.target.value }))}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.reservedBytes}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.reserved}
                    onChange={(e) => setForm((prev) => ({ ...prev, reserved: e.target.value }))}
                    placeholder="12, 34, 56"
                  />
                </div>
                <div className="sm:col-span-2">
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.localAddresses}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.localAddresses}
                    onChange={(e) =>
                      setForm((prev) => ({ ...prev, localAddresses: e.target.value }))
                    }
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.mtu}
                  </label>
                  <Input
                    dir="ltr"
                    type="number"
                    className="font-mono text-xs"
                    value={form.mtu}
                    onChange={(e) => setForm((prev) => ({ ...prev, mtu: e.target.value }))}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.licenseKey}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.licenseKey}
                    onChange={(e) => setForm((prev) => ({ ...prev, licenseKey: e.target.value }))}
                  />
                </div>
              </div>
            </div>
          )}

          {form.protocol === 'wireguard' && (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.outbounds.secretKey}
                </label>
                <Input
                  dir="ltr"
                  className="font-mono text-xs"
                  value={form.secretKey}
                  onChange={(e) => setForm((prev) => ({ ...prev, secretKey: e.target.value }))}
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.outbounds.publicKey}
                </label>
                <Input
                  dir="ltr"
                  className="font-mono text-xs"
                  value={form.publicKey}
                  onChange={(e) => setForm((prev) => ({ ...prev, publicKey: e.target.value }))}
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.outbounds.presharedKey}
                </label>
                <Input
                  dir="ltr"
                  className="font-mono text-xs"
                  value={form.presharedKey}
                  onChange={(e) => setForm((prev) => ({ ...prev, presharedKey: e.target.value }))}
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.outbounds.endpoint}
                </label>
                <Input
                  dir="ltr"
                  className="font-mono text-xs"
                  value={form.endpoint}
                  onChange={(e) => setForm((prev) => ({ ...prev, endpoint: e.target.value }))}
                  placeholder="1.2.3.4:51820"
                />
              </div>
              <div className="sm:col-span-2">
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.outbounds.localAddresses}
                </label>
                <Input
                  dir="ltr"
                  className="font-mono text-xs"
                  value={form.localAddresses}
                  onChange={(e) => setForm((prev) => ({ ...prev, localAddresses: e.target.value }))}
                  placeholder="10.66.0.2/32"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.outbounds.mtu}
                </label>
                <Input
                  dir="ltr"
                  type="number"
                  className="font-mono text-xs"
                  value={form.mtu}
                  onChange={(e) => setForm((prev) => ({ ...prev, mtu: e.target.value }))}
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.outbounds.reservedBytes}
                </label>
                <Input
                  dir="ltr"
                  className="font-mono text-xs"
                  value={form.reserved}
                  onChange={(e) => setForm((prev) => ({ ...prev, reserved: e.target.value }))}
                  placeholder="0, 0, 0"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.outbounds.workers}
                </label>
                <Input
                  dir="ltr"
                  type="number"
                  className="font-mono text-xs"
                  value={form.workers}
                  onChange={(e) => setForm((prev) => ({ ...prev, workers: e.target.value }))}
                />
              </div>
            </div>
          )}

          {form.protocol === 'vless' && (
            <div className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="sm:col-span-2">
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.address}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.address}
                    onChange={(e) => setForm((prev) => ({ ...prev, address: e.target.value }))}
                    placeholder="example.com"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.port}
                  </label>
                  <Input
                    dir="ltr"
                    type="number"
                    className="font-mono text-xs"
                    value={form.port}
                    onChange={(e) => setForm((prev) => ({ ...prev, port: e.target.value }))}
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.uuid}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.uuid}
                    onChange={(e) => setForm((prev) => ({ ...prev, uuid: e.target.value }))}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.flow}
                  </label>
                  <Select
                    value={form.flow}
                    onChange={(v) => setForm((prev) => ({ ...prev, flow: v }))}
                    options={FLOW_OPTIONS}
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.transport}
                  </label>
                  <Select
                    value={form.transport}
                    onChange={(v) => setForm((prev) => ({ ...prev, transport: v }))}
                    options={VLESS_TRANSPORTS}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.security}
                  </label>
                  <Select
                    value={form.security}
                    onChange={(v) => setForm((prev) => ({ ...prev, security: v }))}
                    options={VLESS_SECURITIES}
                  />
                </div>
              </div>

              {(form.transport === 'ws' ||
                form.transport === 'httpupgrade' ||
                form.transport === 'xhttp') && (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.outbounds.path}
                    </label>
                    <Input
                      dir="ltr"
                      className="font-mono text-xs"
                      value={form.path}
                      onChange={(e) => setForm((prev) => ({ ...prev, path: e.target.value }))}
                      placeholder="/"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.outbounds.host}
                    </label>
                    <Input
                      dir="ltr"
                      className="font-mono text-xs"
                      value={form.host}
                      onChange={(e) => setForm((prev) => ({ ...prev, host: e.target.value }))}
                    />
                  </div>
                  {form.transport === 'xhttp' && (
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">
                        {t.outbounds.xhttpMode}
                      </label>
                      <Input
                        dir="ltr"
                        className="font-mono text-xs"
                        value={form.mode}
                        onChange={(e) => setForm((prev) => ({ ...prev, mode: e.target.value }))}
                        placeholder="auto"
                      />
                    </div>
                  )}
                </div>
              )}

              {form.transport === 'grpc' && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.serviceName}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.serviceName}
                    onChange={(e) => setForm((prev) => ({ ...prev, serviceName: e.target.value }))}
                  />
                </div>
              )}

              {form.security !== 'none' && (
                <div className="grid grid-cols-1 gap-3 rounded-lg border border-hairline bg-panel p-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.outbounds.sni}
                    </label>
                    <Input
                      dir="ltr"
                      className="font-mono text-xs"
                      value={form.sni}
                      onChange={(e) => setForm((prev) => ({ ...prev, sni: e.target.value }))}
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.outbounds.fingerprint}
                    </label>
                    <Select
                      value={form.fingerprint}
                      onChange={(v) => setForm((prev) => ({ ...prev, fingerprint: v }))}
                      options={FINGERPRINT_OPTIONS}
                    />
                  </div>
                  {form.security === 'tls' && (
                    <>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">
                          {t.outbounds.alpn}
                        </label>
                        <MultiSelect
                          values={form.alpn}
                          onChange={(vals) => setForm((prev) => ({ ...prev, alpn: vals }))}
                          options={ALPN_OPTIONS}
                        />
                      </div>
                      <div className="flex items-end pb-1">
                        <Switch
                          checked={form.allowInsecure}
                          onChange={(v) => setForm((prev) => ({ ...prev, allowInsecure: v }))}
                          label={t.outbounds.allowInsecure}
                        />
                      </div>
                    </>
                  )}
                  {form.security === 'reality' && (
                    <>
                      <div className="sm:col-span-2">
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">
                          {t.outbounds.realityPublicKey}
                        </label>
                        <Input
                          dir="ltr"
                          className="font-mono text-xs"
                          value={form.realityPublicKey}
                          onChange={(e) =>
                            setForm((prev) => ({ ...prev, realityPublicKey: e.target.value }))
                          }
                        />
                      </div>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">
                          {t.outbounds.shortId}
                        </label>
                        <Input
                          dir="ltr"
                          className="font-mono text-xs"
                          value={form.shortId}
                          onChange={(e) => setForm((prev) => ({ ...prev, shortId: e.target.value }))}
                        />
                      </div>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">
                          {t.outbounds.spiderX}
                        </label>
                        <Input
                          dir="ltr"
                          className="font-mono text-xs"
                          value={form.spiderX}
                          onChange={(e) => setForm((prev) => ({ ...prev, spiderX: e.target.value }))}
                        />
                      </div>
                    </>
                  )}
                </div>
              )}
            </div>
          )}

          {form.protocol === 'vmess' && (
            <div className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="sm:col-span-2">
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.address}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.address}
                    onChange={(e) => setForm((prev) => ({ ...prev, address: e.target.value }))}
                    placeholder="example.com"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.port}
                  </label>
                  <Input
                    dir="ltr"
                    type="number"
                    className="font-mono text-xs"
                    value={form.port}
                    onChange={(e) => setForm((prev) => ({ ...prev, port: e.target.value }))}
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="sm:col-span-2">
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.uuid}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.uuid}
                    onChange={(e) => setForm((prev) => ({ ...prev, uuid: e.target.value }))}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.alterId}
                  </label>
                  <Input
                    dir="ltr"
                    type="number"
                    className="font-mono text-xs"
                    value={form.alterId}
                    onChange={(e) => setForm((prev) => ({ ...prev, alterId: e.target.value }))}
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.security}
                  </label>
                  <Select
                    value={form.vmessSecurity}
                    onChange={(v) => setForm((prev) => ({ ...prev, vmessSecurity: v }))}
                    options={VMESS_SECURITIES}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.transport}
                  </label>
                  <Select
                    value={form.transport}
                    onChange={(v) => setForm((prev) => ({ ...prev, transport: v }))}
                    options={VMESS_TRANSPORTS}
                  />
                </div>
              </div>

              {(form.transport === 'ws' || form.transport === 'httpupgrade') && (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.outbounds.path}
                    </label>
                    <Input
                      dir="ltr"
                      className="font-mono text-xs"
                      value={form.path}
                      onChange={(e) => setForm((prev) => ({ ...prev, path: e.target.value }))}
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.outbounds.host}
                    </label>
                    <Input
                      dir="ltr"
                      className="font-mono text-xs"
                      value={form.host}
                      onChange={(e) => setForm((prev) => ({ ...prev, host: e.target.value }))}
                    />
                  </div>
                </div>
              )}

              {form.transport === 'grpc' && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.serviceName}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.serviceName}
                    onChange={(e) => setForm((prev) => ({ ...prev, serviceName: e.target.value }))}
                  />
                </div>
              )}

              <div className="space-y-3 rounded-lg border border-hairline bg-panel p-3">
                <Switch
                  checked={form.vmessTls}
                  onChange={(v) => setForm((prev) => ({ ...prev, vmessTls: v }))}
                  label={t.outbounds.enableTls}
                />
                {form.vmessTls && (
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">
                        {t.outbounds.sni}
                      </label>
                      <Input
                        dir="ltr"
                        className="font-mono text-xs"
                        value={form.sni}
                        onChange={(e) => setForm((prev) => ({ ...prev, sni: e.target.value }))}
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">
                        {t.outbounds.fingerprint}
                      </label>
                      <Select
                        value={form.fingerprint}
                        onChange={(v) => setForm((prev) => ({ ...prev, fingerprint: v }))}
                        options={FINGERPRINT_OPTIONS}
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">
                        {t.outbounds.alpn}
                      </label>
                      <MultiSelect
                        values={form.alpn}
                        onChange={(vals) => setForm((prev) => ({ ...prev, alpn: vals }))}
                        options={ALPN_OPTIONS}
                      />
                    </div>
                    <div className="flex items-end pb-1">
                      <Switch
                        checked={form.allowInsecure}
                        onChange={(v) => setForm((prev) => ({ ...prev, allowInsecure: v }))}
                        label={t.outbounds.allowInsecure}
                      />
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </Modal>
    </div>
  );
}
