import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import QRCode from 'qrcode';
import {
  AlertTriangle,
  Check,
  Clock,
  Copy,
  Download,
  ExternalLink,
  Link2,
  Pencil,
  Plus,
  Power,
  QrCode,
  RotateCcw,
  Search,
  Smartphone,
  Trash2,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { copyToClipboard } from '../lib/clipboard';
import { useI18n } from '../i18n/I18nContext';
import { bytesToGB, cn, formatBytes, gbToBytes } from '../lib/utils';
import type { Admin, ClientExportResponse, ClientItem } from '../types';
import { Badge, Button, Card, Input, Modal, UnitInput } from '../components/ui/Primitives';
import { Select } from '../components/ui/Select';
import { Switch } from '../components/ui/Controls';

interface ClientsPageProps {
  currentAdmin: Admin;
}

export function ClientsPage({ currentAdmin }: ClientsPageProps) {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();

  const [search, setSearch] = useState('');
  const [nodeFilter, setNodeFilter] = useState('');
  const [inboundFilter, setInboundFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');

  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<ClientItem | null>(null);
  const [formError, setFormError] = useState('');

  const [inboundId, setInboundId] = useState('');
  const [emailOrName, setEmailOrName] = useState('');
  const [trafficLimitGB, setTrafficLimitGB] = useState('0');
  const [expiryDate, setExpiryDate] = useState('');
  const [onHold, setOnHold] = useState(false);
  const [onHoldDays, setOnHoldDays] = useState('30');
  const [maxDevices, setMaxDevices] = useState('1');
  const [enabled, setEnabled] = useState(true);

  const [exportModalOpen, setExportModalOpen] = useState(false);
  const [exportData, setExportData] = useState<ClientExportResponse | null>(null);
  const [exportIndex, setExportIndex] = useState(0);
  const [qrUrl, setQrUrl] = useState('');
  const [copiedKey, setCopiedKey] = useState('');

  const nodesQuery = useQuery({ queryKey: ['nodes'], queryFn: api.listNodes });
  const inboundsQuery = useQuery({ queryKey: ['inbounds'], queryFn: () => api.listInbounds() });
  const settingsQuery = useQuery({ queryKey: ['settings'], queryFn: api.getSettings });
  const clientsQuery = useQuery({
    queryKey: ['clients', nodeFilter, inboundFilter, statusFilter, search],
    queryFn: () =>
      api.listClients({
        node_id: nodeFilter ? Number(nodeFilter) : undefined,
        inbound_id: inboundFilter ? Number(inboundFilter) : undefined,
        status: statusFilter || undefined,
        search: search.trim() || undefined,
      }),
    refetchInterval: 15000,
  });

  const canCreate = currentAdmin.role === 'super_admin' || currentAdmin.permissions.can_create_client;
  const canEdit = currentAdmin.role === 'super_admin' || currentAdmin.permissions.can_edit_client;
  const canDelete = currentAdmin.role === 'super_admin' || currentAdmin.permissions.can_delete_client;

  useEffect(() => {
    const prefillInbound = searchParams.get('createInbound');
    if (prefillInbound && canCreate) {
      setEditing(null);
      setFormError('');
      setInboundId(prefillInbound);
      setEmailOrName('');
      setTrafficLimitGB('0');
      setExpiryDate('');
      setOnHold(false);
      setOnHoldDays('30');
      setMaxDevices('1');
      setEnabled(true);
      setModalOpen(true);
      setSearchParams({}, { replace: true });
    }
  }, [searchParams, setSearchParams, canCreate]);

  useEffect(() => {
    if (!exportData || !exportData.configs[exportIndex]) {
      setQrUrl('');
      return;
    }
    const payload = exportData.configs[exportIndex].content;
    if (!payload) {
      setQrUrl('');
      return;
    }
    QRCode.toDataURL(payload, { width: 220, margin: 1 })
      .then(setQrUrl)
      .catch(() => setQrUrl(''));
  }, [exportData, exportIndex]);

  const createMutation = useMutation({
    mutationFn: api.createClient,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['clients'] });
      queryClient.invalidateQueries({ queryKey: ['inbounds'] });
      setModalOpen(false);
    },
    onError: (err) => setFormError(err instanceof ApiError ? err.message : 'Failed to create client'),
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, payload }: { id: number; payload: Parameters<typeof api.updateClient>[1] }) =>
      api.updateClient(id, payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['clients'] });
      setModalOpen(false);
    },
    onError: (err) => setFormError(err instanceof ApiError ? err.message : 'Failed to update client'),
  });

  const toggleMutation = useMutation({
    mutationFn: api.toggleClient,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['clients'] }),
  });

  const resetMutation = useMutation({
    mutationFn: api.resetClientTraffic,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['clients'] }),
  });

  const deleteMutation = useMutation({
    mutationFn: api.deleteClient,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['clients'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    },
  });

  const openCreate = () => {
    setEditing(null);
    setFormError('');
    const firstInb = inboundsQuery.data?.inbounds?.[0];
    setInboundId(firstInb ? String(firstInb.id) : '');
    setEmailOrName('');
    setTrafficLimitGB('0');
    setExpiryDate('');
    setOnHold(false);
    setOnHoldDays('30');
    setMaxDevices('1');
    setEnabled(true);
    setModalOpen(true);
  };

  const openEdit = (cl: ClientItem) => {
    setEditing(cl);
    setFormError('');
    setInboundId(String(cl.inbound_id));
    setEmailOrName(cl.email_or_name);
    setTrafficLimitGB(String(bytesToGB(cl.traffic_limit_bytes)));
    setExpiryDate(cl.expiry_time ? cl.expiry_time.slice(0, 10) : '');
    setOnHold(cl.on_hold);
    setOnHoldDays(String(Math.max(1, Math.round(cl.on_hold_duration_sec / 86400))));
    setMaxDevices(String(cl.max_devices || 1));
    setEnabled(cl.enabled);
    setModalOpen(true);
  };

  const openExport = async (cl: ClientItem) => {
    try {
      const res = await api.exportClient(cl.id);
      setExportData(res);
      setExportIndex(0);
      setExportModalOpen(true);
    } catch {
    }
  };

  const handleCopy = async (key: string, val: string) => {
    const ok = await copyToClipboard(val);
    if (ok) {
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(''), 2000);
    }
  };

  const handleDownload = (filename: string, content: string) => {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError('');
    const trafficBytes = gbToBytes(Number(trafficLimitGB) || 0);
    const holdSec = onHold ? Math.max(1, Number(onHoldDays) || 30) * 86400 : 0;
    const expiryIso = !onHold && expiryDate ? `${expiryDate}T23:59:59Z` : undefined;
    const devLimit = Math.min(10, Math.max(1, Number(maxDevices) || 1));

    if (editing) {
      updateMutation.mutate({
        id: editing.id,
        payload: {
          email_or_name: emailOrName.trim(),
          traffic_limit_bytes: trafficBytes,
          expiry_time: expiryIso,
          on_hold: onHold,
          on_hold_duration_sec: holdSec,
          max_devices: devLimit,
          enabled,
        },
      });
    } else {
      createMutation.mutate({
        inbound_id: Number(inboundId),
        email_or_name: emailOrName.trim(),
        traffic_limit_bytes: trafficBytes,
        expiry_time: expiryIso,
        on_hold: onHold,
        on_hold_duration_sec: holdSec,
        max_devices: devLimit,
        enabled,
      });
    }
  };

  const nodes = nodesQuery.data?.nodes ?? [];
  const inbounds = inboundsQuery.data?.inbounds ?? [];
  const clients = clientsQuery.data?.clients ?? [];
  const activeConfig = exportData?.configs?.[exportIndex];
  const subBaseUrl =
    settingsQuery.data?.settings.effective_sub_url ||
    (typeof window !== 'undefined' ? `${window.location.protocol}//${window.location.hostname}:2096` : '');
  const buildClientSubUrl = (token: string) => `${subBaseUrl}/sub/${token}`;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-ink">{t.clients.title}</h1>
          <p className="mt-0.5 text-xs text-inkMuted">{t.clients.subtitle}</p>
        </div>
        {canCreate && (
          <Button size="sm" onClick={openCreate}>
            <Plus className="h-3.5 w-3.5" />
            {t.clients.addClient}
          </Button>
        )}
      </div>

      <Card className="p-3.5">
        <div className="grid gap-2.5 md:grid-cols-4">
          <div className="relative">
            <Search className="pointer-events-none absolute start-2.5 top-2 h-4 w-4 text-inkMuted" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t.clients.searchPlaceholder}
              className="ps-8"
            />
          </div>
          <Select
            value={nodeFilter}
            onChange={setNodeFilter}
            options={[
              { value: '', label: t.inbounds.allNodes },
              ...nodes.map((n) => ({ value: String(n.id), label: n.name })),
            ]}
          />
          <Select
            value={inboundFilter}
            onChange={setInboundFilter}
            options={[
              { value: '', label: t.clients.allInbounds },
              ...inbounds.map((i) => ({ value: String(i.id), label: `${i.tag} (${i.protocol.toUpperCase()})` })),
            ]}
          />
          <Select
            value={statusFilter}
            onChange={setStatusFilter}
            options={[
              { value: '', label: t.clients.allStatuses },
              { value: 'active', label: t.active },
              { value: 'disabled', label: t.disabled },
              { value: 'online', label: t.online },
              { value: 'on_hold', label: t.clients.onHold },
            ]}
          />
        </div>
      </Card>

      <div className="grid gap-3.5 md:grid-cols-2 xl:grid-cols-3">
        {clients.map((cl) => {
          const trafficPct =
            cl.traffic_limit_bytes > 0
              ? Math.min(100, Math.round((cl.traffic_used_bytes / cl.traffic_limit_bytes) * 100))
              : 0;
          const isWaitingHold = cl.on_hold && !cl.first_connected_at;

          return (
            <Card key={cl.id} className="flex flex-col justify-between p-4">
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span
                        className={`h-2 w-2 shrink-0 rounded-full ${cl.online ? 'bg-emerald-500' : 'bg-zinc-500'}`}
                      />
                      <span className="truncate text-sm font-semibold text-ink">{cl.email_or_name}</span>
                    </div>
                    <div className="mt-0.5 text-xs text-inkMuted">
                      {cl.node_name} · {cl.inbound_tag} ({cl.inbound_protocol?.toUpperCase()})
                    </div>
                  </div>
                  <Badge tone={cl.enabled ? 'emerald' : 'rose'}>
                    {cl.enabled ? t.active : t.disabled}
                  </Badge>
                </div>

                <div className="flex flex-wrap gap-1.5">
                  <Badge tone="neutral">
                    <Smartphone className="h-3 w-3" /> {cl.max_devices} {t.clients.devicesBadge}
                  </Badge>
                  {isWaitingHold && (
                    <Badge tone="amber">
                      <Clock className="h-3 w-3" /> {t.clients.onHold} ({Math.round(cl.on_hold_duration_sec / 86400)}d)
                    </Badge>
                  )}
                  {cl.flapping_count > 0 && (
                    <Badge tone="rose">
                      <AlertTriangle className="h-3 w-3" /> {t.clients.flappingWarning} ({cl.flapping_count})
                    </Badge>
                  )}
                </div>

                <div className="space-y-2 rounded-md border border-hairline bg-subtle p-2.5 text-xs">
                  <div>
                    <div className="mb-1 flex items-center justify-between">
                      <span className="text-inkMuted">{t.clients.traffic}</span>
                      <span dir="ltr" className="font-mono text-ink">
                        {formatBytes(cl.traffic_used_bytes)} /{' '}
                        {cl.traffic_limit_bytes === 0 ? t.unlimited : formatBytes(cl.traffic_limit_bytes)}
                      </span>
                    </div>
                    <div className="h-1.5 overflow-hidden rounded-full bg-hairline">
                      <div
                        className={`h-full rounded-full transition-all ${trafficPct >= 90 ? 'bg-rose-500' : 'bg-emerald-500'}`}
                        style={{ width: `${cl.traffic_limit_bytes === 0 ? 10 : trafficPct}%` }}
                      />
                    </div>
                  </div>

                  <div className="flex items-center justify-between pt-0.5">
                    <span className="text-inkMuted">{t.clients.expiry}</span>
                    <span dir="ltr" className="font-mono text-inkSecondary">
                      {isWaitingHold
                        ? t.clients.waitingFirstConn
                        : cl.expiry_time
                          ? cl.expiry_time.slice(0, 10)
                          : t.unlimited}
                    </span>
                  </div>
                </div>
              </div>

              <div className="mt-3.5 space-y-2 border-t border-hairline pt-3">
                <div className="grid grid-cols-3 gap-1.5">
                  <Button
                    size="sm"
                    variant="primary"
                    className="w-full justify-center whitespace-nowrap px-2"
                    onClick={() => openExport(cl)}
                  >
                    <QrCode className="h-3.5 w-3.5 shrink-0" />
                    <span className="truncate">{t.clients.exportConfig}</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    className={cn(
                      'w-full justify-center whitespace-nowrap px-2',
                      copiedKey === `row-sub-${cl.id}` && 'border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400',
                    )}
                    onClick={() => handleCopy(`row-sub-${cl.id}`, buildClientSubUrl(cl.sub_token))}
                  >
                    {copiedKey === `row-sub-${cl.id}` ? (
                      <Check className="h-3.5 w-3.5 shrink-0 text-emerald-500" />
                    ) : (
                      <Link2 className="h-3.5 w-3.5 shrink-0 text-emerald-500" />
                    )}
                    <span className="truncate">{copiedKey === `row-sub-${cl.id}` ? t.copied : t.clients.copySubLink}</span>
                  </Button>
                  <a
                    href={`${buildClientSubUrl(cl.sub_token)}?format=html`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex w-full items-center justify-center gap-1 whitespace-nowrap rounded-md border border-hairline bg-subtle px-2 py-1.5 text-xs font-medium text-ink transition-colors hover:border-hairlineHover hover:bg-hairline"
                  >
                    <ExternalLink className="h-3.5 w-3.5 shrink-0 text-emerald-500" />
                    <span className="truncate">{t.clients.openSubPage}</span>
                  </a>
                </div>

                {(canEdit || canDelete) && (
                  <div className="flex items-center justify-between gap-1.5 rounded-md border border-hairline bg-subtle/60 px-2 py-1">
                    <span className="text-[10px] font-medium uppercase tracking-wide text-inkMuted">
                      {t.actions}
                    </span>
                    <div className="flex items-center gap-1">
                      {canEdit && (
                        <>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 w-7 p-0"
                            title={t.clients.toggleEnable}
                            onClick={() => toggleMutation.mutate(cl.id)}
                          >
                            <Power className="h-3.5 w-3.5" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 w-7 p-0"
                            title={t.clients.resetTraffic}
                            onClick={() => resetMutation.mutate(cl.id)}
                          >
                            <RotateCcw className="h-3.5 w-3.5" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 w-7 p-0"
                            title={t.edit}
                            onClick={() => openEdit(cl)}
                          >
                            <Pencil className="h-3.5 w-3.5" />
                          </Button>
                        </>
                      )}
                      {canDelete && (
                        <Button
                          size="sm"
                          variant="ghost"
                          className="h-7 w-7 p-0 text-rose-500 hover:bg-rose-500/10 hover:text-rose-600"
                          title={t.delete}
                          onClick={() => {
                            if (window.confirm(`${t.confirmDelete} (${cl.email_or_name})`)) {
                              deleteMutation.mutate(cl.id);
                            }
                          }}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      )}
                    </div>
                  </div>
                )}
              </div>
            </Card>
          );
        })}
        {clients.length === 0 && (
          <Card className="col-span-full p-8 text-center text-xs text-inkMuted">
            {t.clients.noClients}
          </Card>
        )}
      </div>

      <Modal
        open={modalOpen}
        title={editing ? `${t.clients.editClient}: ${editing.email_or_name}` : t.clients.addClient}
        onClose={() => setModalOpen(false)}
      >
        <form onSubmit={handleSubmit} className="space-y-4">
          {!editing && (
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbound}</label>
              <Select
                value={inboundId}
                onChange={setInboundId}
                placeholder="--"
                options={inbounds.map((i) => ({
                  value: String(i.id),
                  label: `${i.tag} — ${i.node_name ?? ''}`,
                  description: i.protocol.toUpperCase(),
                }))}
              />
            </div>
          )}

          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {t.clients.emailOrName}
            </label>
            <Input
              required
              value={emailOrName}
              onChange={(e) => setEmailOrName(e.target.value)}
              placeholder="user@example.com"
            />
          </div>

          <div className="grid gap-3.5 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.trafficLimitGB}
              </label>
              <UnitInput
                unit="GB"
                type="number"
                min={0}
                step="0.5"
                value={trafficLimitGB}
                onChange={(e) => setTrafficLimitGB(e.target.value)}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.maxDevices}
              </label>
              <Input
                type="number"
                min={1}
                max={10}
                className="font-mono"
                value={maxDevices}
                onChange={(e) => setMaxDevices(e.target.value)}
              />
            </div>
          </div>

          <Switch checked={onHold} onChange={setOnHold} label={t.clients.onHoldMode} />

          {onHold ? (
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.onHoldDays}
              </label>
              <Input
                type="number"
                min={1}
                className="font-mono"
                value={onHoldDays}
                onChange={(e) => setOnHoldDays(e.target.value)}
              />
            </div>
          ) : (
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.expiryDate}
              </label>
              <Input type="date" value={expiryDate} onChange={(e) => setExpiryDate(e.target.value)} />
            </div>
          )}

          <Switch checked={enabled} onChange={setEnabled} label={t.enabled} />

          {formError && (
            <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-400">
              {formError}
            </div>
          )}

          <div className="flex justify-end gap-2">
            <Button type="button" variant="secondary" onClick={() => setModalOpen(false)}>
              {t.cancel}
            </Button>
            <Button type="submit" disabled={createMutation.isPending || updateMutation.isPending}>
              {editing ? t.saveChanges : t.create}
            </Button>
          </div>
        </form>
      </Modal>

      <Modal open={exportModalOpen} size="lg" title={t.clients.exportTitle} onClose={() => setExportModalOpen(false)}>
        {exportData && (
          <div className="space-y-4">
            {exportData.configs.length > 1 && (
              <div className="flex flex-wrap gap-1.5 border-b border-hairline pb-3">
                {exportData.configs.map((cfg, idx) => (
                  <button
                    key={`${cfg.host_id ?? idx}-${cfg.label}`}
                    type="button"
                    onClick={() => setExportIndex(idx)}
                    className={cn(
                      'inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors',
                      exportIndex === idx
                        ? 'border-accent bg-accent text-white'
                        : 'border-hairline bg-subtle text-inkSecondary hover:border-hairlineHover hover:text-ink',
                    )}
                  >
                    <span>{cfg.label}</span>
                    {cfg.is_remote && (
                      <span
                        className={cn(
                          'rounded px-1 py-0.5 text-[10px] font-semibold',
                          exportIndex === idx
                            ? 'bg-white/20 text-white'
                            : 'bg-teal-500/15 text-teal-600 dark:text-teal-400',
                        )}
                      >
                        {cfg.remote_panel_type === '3xui' ? '3x-ui' : 'MixGate'}
                      </span>
                    )}
                    {cfg.address && (
                      <span
                        dir="ltr"
                        className={cn(
                          'font-mono text-[10px]',
                          exportIndex === idx ? 'text-white/80' : 'text-inkMuted',
                        )}
                      >
                        {cfg.address}
                        {cfg.port ? `:${cfg.port}` : ''}
                      </span>
                    )}
                  </button>
                ))}
              </div>
            )}

            {(exportData.remote_bindings ?? []).length > 0 && (
              <div className="rounded-md border border-teal-500/25 bg-teal-500/5 px-3 py-2 text-xs">
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="font-semibold text-teal-700 dark:text-teal-300">
                    {t.nodes.linkedRemoteConfigs}
                  </span>
                  <Badge tone="emerald">{exportData.remote_bindings?.length}</Badge>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {(exportData.remote_bindings ?? []).map((b) => (
                    <Badge key={b.id} tone="neutral">
                      {b.node_panel_name} · {b.remote_email}
                    </Badge>
                  ))}
                </div>
              </div>
            )}

            {activeConfig && (() => {
              const proto = (activeConfig.is_remote ? activeConfig.remote_protocol : exportData.protocol) || exportData.protocol;
              const isWG = !activeConfig.is_remote && (proto === 'wireguard' || proto === 'amneziawg');
              const isOvpn = !activeConfig.is_remote && proto === 'openvpn';
              const isMobileConfig = !activeConfig.is_remote && activeConfig.filename.toLowerCase().endsWith('.mobileconfig');
              const canDownloadFile = isWG || isOvpn || isMobileConfig;
              const downloadLabel = isOvpn ? t.clients.downloadOvpn : isWG ? t.clients.downloadConf : t.download;

              let securityLabel = (exportData.security || '').toUpperCase();
              let networkLabel = (exportData.network || '').toUpperCase();
              let missingRealityKey = false;
              if (activeConfig.share_uri && activeConfig.share_uri.includes('?')) {
                try {
                  const parsed = new URL(activeConfig.share_uri);
                  const secQ = parsed.searchParams.get('security');
                  const typeQ = parsed.searchParams.get('type');
                  if (secQ) securityLabel = secQ.toUpperCase();
                  if (typeQ) networkLabel = typeQ.toUpperCase();
                  if (secQ === 'reality' && (!parsed.searchParams.get('pbk') || !parsed.searchParams.get('sni'))) {
                    missingRealityKey = true;
                  }
                } catch {
                }
              }
              const warnings = [...(exportData.warnings ?? [])];
              if (missingRealityKey && warnings.length === 0) {
                warnings.push(t.clients.missingRealityKeysWarn);
              }

              return (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-hairline bg-panel px-3 py-2 text-xs">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge tone="emerald">{proto.toUpperCase()}</Badge>
                      {securityLabel && securityLabel !== 'NONE' && (
                        <Badge tone={securityLabel === 'REALITY' ? 'amber' : 'neutral'}>{securityLabel}</Badge>
                      )}
                      {securityLabel === 'NONE' && <Badge tone="neutral">NONE</Badge>}
                      {networkLabel && <Badge tone="neutral">{networkLabel}</Badge>}
                      {activeConfig.label && (
                        <span className="ms-1 font-medium text-ink">{activeConfig.label}</span>
                      )}
                    </div>
                    {activeConfig.address && (
                      <span dir="ltr" className="font-mono text-emerald-600 dark:text-emerald-400">
                        {activeConfig.address}
                        {activeConfig.port ? `:${activeConfig.port}` : ''}
                      </span>
                    )}
                  </div>

                  {warnings.length > 0 && (
                    <div className="flex items-start gap-2 rounded-md border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300">
                      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                      <div className="space-y-0.5">
                        {warnings.map((w, idx) => (
                          <div key={idx}>{w}</div>
                        ))}
                      </div>
                    </div>
                  )}

                  {qrUrl && (
                    <div className="flex justify-center rounded-lg border border-hairline bg-subtle p-4">
                      <img src={qrUrl} alt="Client QR" className="h-52 w-52 rounded-md bg-white p-2" />
                    </div>
                  )}

                  <div className="space-y-2">
                    <pre
                      dir="ltr"
                      className="max-h-40 overflow-auto rounded-md border border-hairline bg-panel p-3 font-mono text-[11px] leading-relaxed text-emerald-600 dark:text-emerald-400 whitespace-pre-wrap break-all"
                    >
                      {activeConfig.content}
                    </pre>
                    <div className="flex flex-wrap justify-end gap-2">
                      <Button
                        size="sm"
                        variant={copiedKey === 'cfg' ? 'primary' : 'secondary'}
                        onClick={() => handleCopy('cfg', activeConfig.content)}
                      >
                        {copiedKey === 'cfg' ? (
                          <Check className="h-3.5 w-3.5" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" />
                        )}
                        {copiedKey === 'cfg' ? t.copied : t.copy}
                      </Button>
                      {canDownloadFile && (
                        <Button
                          size="sm"
                          variant="primary"
                          onClick={() => handleDownload(activeConfig.filename, activeConfig.content)}
                        >
                          <Download className="h-3.5 w-3.5" />
                          {downloadLabel}
                        </Button>
                      )}
                    </div>
                  </div>
                </div>
              );
            })()}

            <div className="border-t border-hairline pt-3">
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.clients.subLink}</label>
              <div className="flex flex-wrap gap-2">
                <Input dir="ltr" readOnly value={exportData.sub_url} className="min-w-[220px] flex-1 font-mono text-xs" />
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => handleCopy('sub', exportData.sub_url)}
                >
                  {copiedKey === 'sub' ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedKey === 'sub' ? t.copied : t.clients.copySubLink}
                </Button>
                <a
                  href={exportData.sub_page_url || `${exportData.sub_url}?format=html`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center justify-center gap-1.5 rounded-md border border-emerald-600/20 bg-accent px-2.5 py-1.5 text-xs font-medium text-white transition-colors hover:bg-accentHover"
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  {t.clients.openSubPage}
                </a>
              </div>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
