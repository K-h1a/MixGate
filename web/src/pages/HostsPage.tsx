import React, { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowDown,
  ArrowUp,
  Check,
  Copy,
  Globe,
  Pencil,
  Plus,
  Power,
  Server,
  Trash2,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { copyToClipboard } from '../lib/clipboard';
import { useI18n } from '../i18n/I18nContext';
import { cn } from '../lib/utils';
import type { Admin, HostSecurityMode, Inbound, InboundHost } from '../types';
import { Badge, Button, Card, Input, Modal } from '../components/ui/Primitives';
import { Select, type SelectOption } from '../components/ui/Select';
import { MultiSelect } from '../components/ui/MultiSelect';
import { Accordion, SegmentedControl, Switch } from '../components/ui/Controls';

interface HostsPageProps {
  currentAdmin: Admin;
}

type HostModalTab = 'endpoint' | 'tls';

const ALPN_OPTIONS = [
  { value: 'h2', label: 'h2' },
  { value: 'http/1.1', label: 'http/1.1' },
  { value: 'h3', label: 'h3' },
];

const FINGERPRINT_VALUES = [
  'chrome',
  'firefox',
  'safari',
  'ios',
  'android',
  'edge',
  '360',
  'qq',
  'random',
  'randomized',
];

function buildLivePreview(
  inbound: Inbound | undefined,
  fields: {
    remark: string;
    address: string;
    port: number;
    security: HostSecurityMode;
    sni: string;
    httpHost: string;
    path: string;
    fingerprint: string;
    alpn: string[];
    pinnedCertSha256: string;
    echConfigList: string;
    xhttpExtraJson: string;
    allowInsecure: boolean;
  },
): string {
  const proto = inbound?.protocol ?? 'vless';
  const addr = fields.address.trim() || inbound?.node_host || 'example.com';
  const effectivePort = fields.port > 0 ? fields.port : inbound?.listen_port ?? 443;
  const formattedHost = addr.includes(':') && !addr.startsWith('[') ? `[${addr}]` : addr;
  const remark = (fields.remark.trim() || '{email}')
    .replace(/\{email\}/g, 'alice')
    .replace(/\{tag\}/g, inbound?.tag ?? 'inbound')
    .replace(/\{node\}/g, inbound?.node_name ?? 'node');

  if (proto === 'wireguard' || proto === 'amneziawg') {
    return `[Peer]\nEndpoint = ${formattedHost}:${effectivePort}\nAllowedIPs = 0.0.0.0/0, ::/0`;
  }
  if (proto === 'mtproto') {
    return `tg://proxy?server=${encodeURIComponent(addr)}&port=${effectivePort}&secret=ee<secret>`;
  }
  if (proto === 'openvpn') {
    return `remote ${addr} ${effectivePort}`;
  }
  if (proto === 'ikev2' || proto === 'l2tp_ipsec') {
    return `Server: ${addr} (Port ${effectivePort})`;
  }
  if (proto === 'dokodemo') {
    return `${formattedHost}:${effectivePort}`;
  }
  if (proto === 'socks5') {
    return `socks://<auth>@${formattedHost}:${effectivePort}#${encodeURIComponent(remark)}`;
  }
  if (proto === 'http') {
    return `http://<user>:<pass>@${formattedHost}:${effectivePort}#${encodeURIComponent(remark)}`;
  }
  if (proto === 'shadowsocks') {
    return `ss://<method:pass>@${formattedHost}:${effectivePort}#${encodeURIComponent(remark)}`;
  }

  let parsedStream: Record<string, any> = {};
  try {
    const parsed = JSON.parse(inbound?.settings_json || '{}');
    parsedStream = parsed.stream ?? {};
  } catch {
    parsedStream = {};
  }

  if (proto === 'hysteria2') {
    const q = new URLSearchParams();
    const sni = fields.sni.trim() || parsedStream.tls?.server_name || '';
    if (sni) q.set('sni', sni);
    if (fields.allowInsecure) q.set('insecure', '1');
    if (fields.pinnedCertSha256.trim()) q.set('pinSHA256', fields.pinnedCertSha256.trim());
    return `hysteria2://<password>@${formattedHost}:${effectivePort}?${q.toString()}#${encodeURIComponent(remark)}`;
  }

  const netType = String(parsedStream.network || 'raw');
  const q = new URLSearchParams();
  if (proto === 'vless') q.set('encryption', 'none');
  q.set('type', netType === 'raw' ? 'tcp' : netType);

  const inheritedSec = String(parsedStream.security || 'none');
  const effectiveSec = fields.security === 'same' ? inheritedSec : fields.security;
  q.set('security', effectiveSec);

  const effPath =
    fields.path.trim() ||
    parsedStream.ws?.path ||
    parsedStream.xhttp?.path ||
    parsedStream.httpupgrade?.path ||
    parsedStream.grpc?.service_name ||
    '';
  const effHost =
    fields.httpHost.trim() ||
    parsedStream.ws?.host ||
    parsedStream.xhttp?.host ||
    parsedStream.httpupgrade?.host ||
    parsedStream.grpc?.authority ||
    '';

  if (effPath) {
    q.set(netType === 'grpc' ? 'serviceName' : 'path', effPath);
  }
  if (effHost) {
    q.set(netType === 'grpc' ? 'authority' : 'host', effHost);
  }

  if (effectiveSec !== 'none') {
    const effSni =
      fields.sni.trim() ||
      (effectiveSec === 'reality'
        ? parsedStream.reality?.server_names?.[0]
        : parsedStream.tls?.server_name) ||
      '';
    if (effSni) q.set('sni', effSni);
    const effFp =
      fields.fingerprint.trim() ||
      (effectiveSec === 'reality'
        ? parsedStream.reality?.fingerprint || 'chrome'
        : parsedStream.tls?.fingerprint) ||
      '';
    if (effFp) q.set('fp', effFp);
    if (fields.alpn.length > 0) q.set('alpn', fields.alpn.join(','));
    if (fields.allowInsecure) q.set('allowInsecure', '1');
    if (fields.pinnedCertSha256.trim()) q.set('pcs', fields.pinnedCertSha256.trim());
    if (fields.echConfigList.trim()) q.set('ech', fields.echConfigList.trim());
  }
  if (fields.xhttpExtraJson.trim() && netType === 'xhttp') {
    q.set('extra', fields.xhttpExtraJson.trim());
  }

  const scheme = proto === 'trojan' ? 'trojan://<password>' : proto === 'vmess' ? 'vmess://<uuid>' : 'vless://<uuid>';
  return `${scheme}@${formattedHost}:${effectivePort}?${q.toString()}#${encodeURIComponent(remark)}`;
}

export function HostsPage({ currentAdmin }: HostsPageProps) {
  const { t } = useI18n();
  const queryClient = useQueryClient();

  const [inboundFilter, setInboundFilter] = useState('');
  const [modalOpen, setModalOpen] = useState(false);
  const [activeTab, setActiveTab] = useState<HostModalTab>('endpoint');
  const [editing, setEditing] = useState<InboundHost | null>(null);
  const [formError, setFormError] = useState('');
  const [copiedPreview, setCopiedPreview] = useState(false);

  const [inboundId, setInboundId] = useState('');
  const [remark, setRemark] = useState('{email} - {tag}');
  const [address, setAddress] = useState('');
  const [port, setPort] = useState('0');
  const [security, setSecurity] = useState<HostSecurityMode>('same');
  const [sni, setSni] = useState('');
  const [httpHost, setHttpHost] = useState('');
  const [path, setPath] = useState('');
  const [fingerprint, setFingerprint] = useState('');
  const [alpn, setAlpn] = useState<string[]>([]);
  const [pinnedCertSha256, setPinnedCertSha256] = useState('');
  const [echConfigList, setEchConfigList] = useState('');
  const [xhttpExtraJson, setXhttpExtraJson] = useState('');
  const [allowInsecure, setAllowInsecure] = useState(false);
  const [enabled, setEnabled] = useState(true);

  const inboundsQuery = useQuery({
    queryKey: ['inbounds'],
    queryFn: () => api.listInbounds(),
  });

  const hostsQuery = useQuery({
    queryKey: ['hosts', inboundFilter],
    queryFn: () => api.listHosts(inboundFilter ? Number(inboundFilter) : undefined),
  });

  const canManage =
    currentAdmin.role === 'super_admin' ||
    Boolean(currentAdmin.permissions.can_manage_hosts || currentAdmin.permissions.can_manage_inbounds);

  const createMutation = useMutation({
    mutationFn: api.createHost,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['hosts'] });
      setModalOpen(false);
    },
    onError: (err) => setFormError(err instanceof ApiError ? err.message : 'Failed to create host'),
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, payload }: { id: string; payload: Parameters<typeof api.updateHost>[1] }) =>
      api.updateHost(id, payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['hosts'] });
      setModalOpen(false);
    },
    onError: (err) => setFormError(err instanceof ApiError ? err.message : 'Failed to update host'),
  });

  const toggleMutation = useMutation({
    mutationFn: api.toggleHost,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['hosts'] }),
  });

  const deleteMutation = useMutation({
    mutationFn: api.deleteHost,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['hosts'] }),
  });

  const reorderMutation = useMutation({
    mutationFn: api.reorderHosts,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['hosts'] }),
  });

  const inbounds = inboundsQuery.data?.inbounds ?? [];
  const hosts = hostsQuery.data?.hosts ?? [];

  const selectedInbound = useMemo(
    () => inbounds.find((i) => String(i.id) === inboundId),
    [inbounds, inboundId],
  );

  const fingerprintOptions = useMemo<SelectOption[]>(
    () => [
      { value: '', label: t.hosts.fingerprintInherit },
      ...FINGERPRINT_VALUES.map((fp) => ({ value: fp, label: fp })),
    ],
    [t.hosts.fingerprintInherit],
  );

  const inboundSelectOptions = useMemo<SelectOption[]>(
    () =>
      inbounds.map((inb) => ({
        value: String(inb.id),
        label: inb.tag,
        description: `${inb.node_name ?? ''} · ${inb.protocol.toUpperCase()} :${inb.listen_port}`,
      })),
    [inbounds],
  );

  const groupedByInbound = useMemo(() => {
    const map = new Map<number, { inbound: Inbound; hosts: InboundHost[] }>();
    const targetInbounds = inboundFilter
      ? inbounds.filter((i) => String(i.id) === inboundFilter)
      : inbounds;
    for (const inb of targetInbounds) {
      map.set(inb.id, { inbound: inb, hosts: [] });
    }
    for (const h of hosts) {
      const group = map.get(h.inbound_id);
      if (group) {
        group.hosts.push(h);
      }
    }
    return Array.from(map.values());
  }, [inbounds, hosts, inboundFilter]);

  const openCreate = (preselectInboundId?: number) => {
    setEditing(null);
    setFormError('');
    setActiveTab('endpoint');
    const targetId = preselectInboundId ?? (inboundFilter ? Number(inboundFilter) : inbounds[0]?.id);
    setInboundId(targetId ? String(targetId) : '');
    setRemark('{email} - {tag}');
    setAddress('');
    setPort('0');
    setSecurity('same');
    setSni('');
    setHttpHost('');
    setPath('');
    setFingerprint('');
    setAlpn([]);
    setPinnedCertSha256('');
    setEchConfigList('');
    setXhttpExtraJson('');
    setAllowInsecure(false);
    setEnabled(true);
    setModalOpen(true);
  };

  const openEdit = (h: InboundHost) => {
    setEditing(h);
    setFormError('');
    setActiveTab('endpoint');
    setInboundId(String(h.inbound_id));
    setRemark(h.remark);
    setAddress(h.address);
    setPort(String(h.port));
    setSecurity(h.security || 'same');
    setSni(h.sni || '');
    setHttpHost(h.http_host || '');
    setPath(h.path || '');
    setFingerprint(h.fingerprint || '');
    setAlpn(Array.isArray(h.alpn) ? h.alpn : []);
    setPinnedCertSha256(h.pinned_cert_sha256 || '');
    setEchConfigList(h.ech_config_list || '');
    setXhttpExtraJson(h.xhttp_extra_json || '');
    setAllowInsecure(Boolean(h.allow_insecure));
    setEnabled(Boolean(h.enabled));
    setModalOpen(true);
  };

  const handleMove = (groupHosts: InboundHost[], index: number, delta: -1 | 1, groupInboundId: number) => {
    const targetIdx = index + delta;
    if (targetIdx < 0 || targetIdx >= groupHosts.length) return;
    const nextOrder = [...groupHosts];
    const [moved] = nextOrder.splice(index, 1);
    nextOrder.splice(targetIdx, 0, moved);
    reorderMutation.mutate({
      inbound_id: groupInboundId,
      ids: nextOrder.map((item) => item.id),
    });
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError('');
    if (!inboundId) {
      setFormError('Target inbound is required');
      return;
    }
    if (!address.trim()) {
      setFormError('Connection address is required');
      return;
    }
    if (xhttpExtraJson.trim()) {
      try {
        JSON.parse(xhttpExtraJson.trim());
      } catch {
        setFormError('XHTTP Extra JSON must be valid JSON');
        return;
      }
    }

    const payload = {
      inbound_id: Number(inboundId),
      remark: remark.trim(),
      address: address.trim(),
      port: Number(port) || 0,
      security,
      sni: sni.trim(),
      http_host: httpHost.trim(),
      path: path.trim(),
      fingerprint: fingerprint.trim(),
      alpn,
      pinned_cert_sha256: pinnedCertSha256.trim(),
      ech_config_list: echConfigList.trim(),
      xhttp_extra_json: xhttpExtraJson.trim(),
      allow_insecure: allowInsecure,
      enabled,
    };

    if (editing) {
      updateMutation.mutate({ id: editing.id, payload });
    } else {
      createMutation.mutate(payload);
    }
  };

  const livePreview = useMemo(
    () =>
      buildLivePreview(selectedInbound, {
        remark,
        address,
        port: Number(port) || 0,
        security,
        sni,
        httpHost,
        path,
        fingerprint,
        alpn,
        pinnedCertSha256,
        echConfigList,
        xhttpExtraJson,
        allowInsecure,
      }),
    [
      selectedInbound,
      remark,
      address,
      port,
      security,
      sni,
      httpHost,
      path,
      fingerprint,
      alpn,
      pinnedCertSha256,
      echConfigList,
      xhttpExtraJson,
      allowInsecure,
    ],
  );

  const appendRemarkVar = (variable: string) => {
    setRemark((prev) => (prev ? `${prev} ${variable}` : variable));
  };

  const copyPreview = async () => {
    const ok = await copyToClipboard(livePreview);
    if (ok) {
      setCopiedPreview(true);
      window.setTimeout(() => setCopiedPreview(false), 2000);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-ink">{t.hosts.title}</h1>
          <p className="mt-0.5 text-xs text-inkMuted">{t.hosts.subtitle}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="w-56">
            <Select
              value={inboundFilter}
              onChange={setInboundFilter}
              options={[
                { value: '', label: t.hosts.allInbounds },
                ...inboundSelectOptions,
              ]}
            />
          </div>
          {canManage && (
            <Button onClick={() => openCreate()} disabled={inbounds.length === 0}>
              <Plus className="h-4 w-4" />
              {t.hosts.addHost}
            </Button>
          )}
        </div>
      </div>

      {groupedByInbound.length === 0 ? (
        <Card className="p-8 text-center text-xs text-inkMuted">{t.inbounds.noInbounds}</Card>
      ) : (
        <div className="space-y-4">
          {groupedByInbound.map(({ inbound, hosts: groupHosts }) => (
            <Card key={inbound.id} className="overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline bg-panel px-4 py-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Globe className="h-4 w-4 text-emerald-500" />
                  <span className="text-sm font-semibold text-ink">{inbound.tag}</span>
                  <Badge tone="emerald" className="font-mono uppercase">
                    {inbound.protocol}
                  </Badge>
                  <Badge tone="neutral" className="font-mono">
                    :{inbound.listen_port}
                  </Badge>
                  {inbound.node_name && (
                    <Badge tone="slate">
                      <Server className="h-3 w-3" />
                      {inbound.node_name}
                    </Badge>
                  )}
                </div>
                {canManage && (
                  <Button size="sm" variant="secondary" onClick={() => openCreate(inbound.id)}>
                    <Plus className="h-3.5 w-3.5" />
                    {t.hosts.addHost}
                  </Button>
                )}
              </div>

              {groupHosts.length === 0 ? (
                <div className="px-4 py-5 text-xs text-inkMuted">{t.hosts.noHostsForInbound}</div>
              ) : (
                <div className="divide-y divide-hairline">
                  {groupHosts.map((h, idx) => (
                    <div
                      key={h.id}
                      className={cn(
                        'flex flex-wrap items-center justify-between gap-3 px-4 py-3 transition-colors hover:bg-subtle/60',
                        !h.enabled && 'opacity-55',
                      )}
                    >
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-medium text-sm text-ink">
                            {h.remark || inbound.tag}
                          </span>
                          <Badge tone={h.enabled ? 'emerald' : 'neutral'}>
                            {h.enabled ? t.active : t.disabled}
                          </Badge>
                          <Badge tone="neutral" className="font-mono uppercase">
                            {h.security === 'same'
                              ? t.hosts.securitySame
                              : h.security === 'tls'
                                ? 'TLS'
                                : 'None'}
                          </Badge>
                          {h.fingerprint && (
                            <Badge tone="slate" className="font-mono">
                              fp:{h.fingerprint}
                            </Badge>
                          )}
                        </div>
                        <div dir="ltr" className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-xs text-inkSecondary">
                          <span className="text-emerald-600 dark:text-emerald-400">
                            {h.address}:{h.port > 0 ? h.port : inbound.listen_port}
                          </span>
                          {h.port === 0 && (
                            <span className="text-[11px] text-inkMuted">({t.hosts.inheritPort})</span>
                          )}
                          {h.sni && <span className="text-[11px] text-inkMuted">SNI: {h.sni}</span>}
                          {h.http_host && (
                            <span className="text-[11px] text-inkMuted">Host: {h.http_host}</span>
                          )}
                          {h.path && <span className="text-[11px] text-inkMuted">Path: {h.path}</span>}
                        </div>
                      </div>

                      {canManage && (
                        <div className="flex items-center gap-1.5">
                          <Button
                            size="sm"
                            variant="ghost"
                            disabled={idx === 0 || reorderMutation.isPending}
                            onClick={() => handleMove(groupHosts, idx, -1, inbound.id)}
                            title={t.hosts.moveUp}
                          >
                            <ArrowUp className="h-3.5 w-3.5" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            disabled={idx === groupHosts.length - 1 || reorderMutation.isPending}
                            onClick={() => handleMove(groupHosts, idx, 1, inbound.id)}
                            title={t.hosts.moveDown}
                          >
                            <ArrowDown className="h-3.5 w-3.5" />
                          </Button>
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => toggleMutation.mutate(h.id)}
                            title={h.enabled ? t.disabled : t.active}
                          >
                            <Power className="h-3.5 w-3.5" />
                          </Button>
                          <Button size="sm" variant="secondary" onClick={() => openEdit(h)}>
                            <Pencil className="h-3.5 w-3.5" />
                          </Button>
                          <Button
                            size="sm"
                            variant="danger"
                            onClick={() => {
                              if (window.confirm(`${t.confirmDelete} (${h.remark || h.address})`)) {
                                deleteMutation.mutate(h.id);
                              }
                            }}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </Card>
          ))}
        </div>
      )}

      <Modal
        open={modalOpen}
        size="3xl"
        fixedHeight
        noBodyPadding
        title={editing ? `${t.hosts.editHost}: ${editing.remark || editing.address}` : t.hosts.addHost}
        headerExtra={
          selectedInbound && (
            <Badge tone="emerald" className="font-mono uppercase">
              {selectedInbound.protocol} · :{selectedInbound.listen_port}
            </Badge>
          )
        }
        subHeader={
          <div className="flex items-center gap-1 overflow-x-auto px-5">
            {(
              [
                { id: 'endpoint', label: t.hosts.tabEndpoint },
                { id: 'tls', label: t.hosts.tabTlsTransport },
              ] as { id: HostModalTab; label: string }[]
            ).map((tb) => {
              const active = activeTab === tb.id;
              return (
                <button
                  key={tb.id}
                  type="button"
                  onClick={() => setActiveTab(tb.id)}
                  className={cn(
                    'whitespace-nowrap border-b-2 px-3 py-2.5 text-xs font-medium transition-colors',
                    active
                      ? 'border-accent text-ink'
                      : 'border-transparent text-inkMuted hover:text-ink',
                  )}
                >
                  {tb.label}
                </button>
              );
            })}
          </div>
        }
        onClose={() => setModalOpen(false)}
        footer={
          <div className="flex w-full flex-wrap items-center justify-between gap-2">
            <div className="min-w-0 flex-1 text-xs">
              {formError && <span className="text-rose-600 dark:text-rose-400">{formError}</span>}
            </div>
            <div className="flex items-center gap-2">
              <Button type="button" variant="secondary" onClick={() => setModalOpen(false)}>
                {t.cancel}
              </Button>
              <Button
                type="submit"
                form="host-editor-form"
                disabled={createMutation.isPending || updateMutation.isPending}
              >
                {editing ? t.saveChanges : t.create}
              </Button>
            </div>
          </div>
        }
      >
        <form id="host-editor-form" onSubmit={handleSubmit} className="space-y-4 p-5">
          {activeTab === 'endpoint' && (
            <div className="space-y-4">
              <div className="grid gap-3.5 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.hosts.targetInbound}
                  </label>
                  <Select
                    value={inboundId}
                    onChange={setInboundId}
                    options={inboundSelectOptions}
                    placeholder="--"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.hosts.port}
                  </label>
                  <Input
                    dir="ltr"
                    type="number"
                    min={0}
                    max={65535}
                    className="font-mono"
                    value={port}
                    onChange={(e) => setPort(e.target.value)}
                  />
                  <p className="mt-1 text-[11px] text-inkMuted">{t.hosts.portInheritHint}</p>
                </div>
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.hosts.address}
                </label>
                <Input
                  required
                  dir="ltr"
                  className="font-mono"
                  value={address}
                  onChange={(e) => setAddress(e.target.value)}
                  placeholder={t.hosts.addressPlaceholder}
                />
              </div>

              <div>
                <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                  <label className="text-xs font-medium text-inkSecondary">{t.hosts.remark}</label>
                  <div className="flex items-center gap-1">
                    {['{email}', '{tag}', '{node}'].map((chip) => (
                      <button
                        key={chip}
                        type="button"
                        onClick={() => appendRemarkVar(chip)}
                        className="rounded border border-hairline bg-panel px-1.5 py-0.5 font-mono text-[10px] text-inkSecondary transition-colors hover:border-emerald-500/40 hover:text-emerald-600 dark:hover:text-emerald-400"
                      >
                        {chip}
                      </button>
                    ))}
                  </div>
                </div>
                <Input
                  value={remark}
                  onChange={(e) => setRemark(e.target.value)}
                  placeholder={t.hosts.remarkPlaceholder}
                />
                <p className="mt-1 text-[11px] text-inkMuted">{t.hosts.remarkHint}</p>
              </div>

              <Switch checked={enabled} onChange={setEnabled} label={t.enabled} />
            </div>
          )}

          {activeTab === 'tls' && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-hairline bg-panel p-3.5">
                <span className="text-xs font-semibold text-ink">{t.hosts.security}</span>
                <SegmentedControl
                  value={security}
                  onChange={(v) => setSecurity(v as HostSecurityMode)}
                  options={[
                    { value: 'same', label: t.hosts.securitySame },
                    { value: 'tls', label: t.hosts.securityTls },
                    { value: 'none', label: t.hosts.securityNone },
                  ]}
                />
              </div>

              <div className="grid gap-3.5 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.hosts.sni}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={sni}
                    onChange={(e) => setSni(e.target.value)}
                    placeholder="cdn.example.com"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.hosts.fingerprint}
                  </label>
                  <Select
                    value={fingerprint}
                    onChange={setFingerprint}
                    options={fingerprintOptions}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.hosts.httpHost}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={httpHost}
                    onChange={(e) => setHttpHost(e.target.value)}
                    placeholder="app.example.com"
                  />
                  <p className="mt-1 text-[11px] text-inkMuted">{t.hosts.httpHostHint}</p>
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.hosts.pathOverride}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={path}
                    onChange={(e) => setPath(e.target.value)}
                    placeholder="/ws"
                  />
                </div>
              </div>

              <div className="grid gap-3.5 sm:grid-cols-2">
                <div>
                  <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                    {t.hosts.alpn}
                  </label>
                  <MultiSelect values={alpn} onChange={setAlpn} options={ALPN_OPTIONS} />
                </div>
                <div className="flex items-end pb-1">
                  <Switch
                    checked={allowInsecure}
                    onChange={setAllowInsecure}
                    label={t.hosts.allowInsecure}
                  />
                </div>
              </div>

              <Accordion title={t.hosts.advancedSection} badge="TLS / XHTTP" defaultOpen={false}>
                <div className="space-y-3">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.hosts.pinnedCertSha256}
                    </label>
                    <Input
                      dir="ltr"
                      className="font-mono text-xs"
                      value={pinnedCertSha256}
                      onChange={(e) => setPinnedCertSha256(e.target.value)}
                      placeholder="SHA-256 hex or base64"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.hosts.echConfigList}
                    </label>
                    <Input
                      dir="ltr"
                      className="font-mono text-xs"
                      value={echConfigList}
                      onChange={(e) => setEchConfigList(e.target.value)}
                      placeholder="cloudflare-ech.com+https://dns.alidns.com/dns-query"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.hosts.xhttpExtraJson}
                    </label>
                    <textarea
                      dir="ltr"
                      rows={3}
                      value={xhttpExtraJson}
                      onChange={(e) => setXhttpExtraJson(e.target.value)}
                      placeholder='{"scMaxEachPostBytes": 1000000}'
                      className="w-full rounded-md border border-hairline bg-subtle p-2.5 font-mono text-xs text-ink placeholder:text-inkMuted focus:border-accent focus:outline-none"
                    />
                  </div>
                </div>
              </Accordion>
            </div>
          )}

          <div className="rounded-lg border border-hairline bg-panel p-3.5">
            <div className="mb-1.5 flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-ink">{t.hosts.exportPreview}</span>
              <Button type="button" size="sm" variant="ghost" onClick={copyPreview}>
                {copiedPreview ? (
                  <Check className="h-3.5 w-3.5 text-emerald-500" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                {copiedPreview ? t.copied : t.copy}
              </Button>
            </div>
            <pre
              dir="ltr"
              className="max-h-28 overflow-auto rounded-md border border-hairline bg-subtle p-2.5 font-mono text-[11px] text-emerald-600 dark:text-emerald-400 whitespace-pre-wrap break-all"
            >
              {livePreview}
            </pre>
          </div>
        </form>
      </Modal>
    </div>
  );
}
