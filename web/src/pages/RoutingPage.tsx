import React, { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowRight,
  Cloud,
  Cpu,
  GitBranch,
  Info,
  Pencil,
  Plus,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { useI18n } from '../i18n/I18nContext';
import type { Admin, RoutingRule, WARPMode, WhitelistMode } from '../types';
import { Badge, Button, Card, Input, Modal } from '../components/ui/Primitives';
import { Select, type SelectOption } from '../components/ui/Select';
import { SegmentedControl, Switch } from '../components/ui/Controls';

interface RoutingPageProps {
  currentAdmin: Admin;
}

const WARP_DOMAIN_PRESETS = [
  'openai.com',
  'claude.ai',
  'gemini.google.com',
  'spotify.com',
  'geosite:openai',
  'geosite:google-gemini',
];

const IP_BLACKLIST_PRESETS = [
  '10.0.0.0/8',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '100.64.0.0/10',
];

const IP_WHITELIST_PRESETS = ['1.1.1.1/32', '8.8.8.8/32'];

function isValidIPOrCIDR(raw: string): boolean {
  const s = raw.trim();
  if (!s) return false;
  const parts = s.split('/');
  if (parts.length > 2) return false;
  const ip = parts[0];
  const prefixRaw = parts[1];

  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (ipv4Match) {
    for (let i = 1; i <= 4; i++) {
      const octet = Number.parseInt(ipv4Match[i], 10);
      if (octet < 0 || octet > 255) return false;
    }
    if (prefixRaw !== undefined) {
      if (!/^\d{1,2}$/.test(prefixRaw)) return false;
      const p = Number.parseInt(prefixRaw, 10);
      if (p < 0 || p > 32) return false;
    }
    return true;
  }

  if (ip.includes(':')) {
    if (!/^[0-9a-fA-F:]+$/.test(ip)) return false;
    if (prefixRaw !== undefined) {
      if (!/^\d{1,3}$/.test(prefixRaw)) return false;
      const p = Number.parseInt(prefixRaw, 10);
      if (p < 0 || p > 128) return false;
    }
    return true;
  }

  return false;
}

interface RoutingFormState {
  nodeId: string;
  inboundId: string;
  outboundId: string;
  useWarp: boolean;
  warpOutboundId: string;
  warpMode: WARPMode;
  warpDomains: string[];
  ipBlacklist: string[];
  ipWhitelist: string[];
  whitelistMode: WhitelistMode;
  blockPrivateIps: boolean;
  enabled: boolean;
}

function defaultRoutingForm(nodeId: string): RoutingFormState {
  return {
    nodeId,
    inboundId: '',
    outboundId: 'direct',
    useWarp: false,
    warpOutboundId: '',
    warpMode: 'all',
    warpDomains: [],
    ipBlacklist: [],
    ipWhitelist: [],
    whitelistMode: 'direct_bypass',
    blockPrivateIps: true,
    enabled: true,
  };
}

export function RoutingPage({ currentAdmin }: RoutingPageProps) {
  const { t } = useI18n();
  const queryClient = useQueryClient();

  const [nodeFilter, setNodeFilter] = useState<string>('all');
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<RoutingRule | null>(null);
  const [form, setForm] = useState<RoutingFormState>(() => defaultRoutingForm(''));
  const [formError, setFormError] = useState('');

  const [domainInput, setDomainInput] = useState('');
  const [blacklistInput, setBlacklistInput] = useState('');
  const [blacklistErr, setBlacklistErr] = useState('');
  const [whitelistInput, setWhitelistInput] = useState('');
  const [whitelistErr, setWhitelistErr] = useState('');

  const canMutate =
    currentAdmin.role === 'super_admin' || Boolean(currentAdmin.permissions.can_manage_routing);

  const nodesQuery = useQuery({
    queryKey: ['nodes'],
    queryFn: api.listNodes,
  });

  const inboundsQuery = useQuery({
    queryKey: ['inbounds'],
    queryFn: () => api.listInbounds(),
  });

  const outboundsQuery = useQuery({
    queryKey: ['outbounds'],
    queryFn: () => api.listOutbounds(),
  });

  const routingQuery = useQuery({
    queryKey: ['routing', nodeFilter],
    queryFn: () =>
      api.listRoutingRules({
        node_id: nodeFilter !== 'all' ? Number(nodeFilter) : undefined,
      }),
  });

  const nodes = nodesQuery.data?.nodes ?? [];
  const allInbounds = inboundsQuery.data?.inbounds ?? [];
  const allOutbounds = outboundsQuery.data?.outbounds ?? [];
  const rules = routingQuery.data?.rules ?? [];

  const nodeFilterOptions = useMemo<SelectOption[]>(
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

  const selectedNodeNum = Number(form.nodeId) || 0;

  const nodeInbounds = useMemo(
    () => allInbounds.filter((i) => i.node_id === selectedNodeNum),
    [allInbounds, selectedNodeNum],
  );

  const nodeOutbounds = useMemo(
    () => allOutbounds.filter((o) => o.node_id === selectedNodeNum),
    [allOutbounds, selectedNodeNum],
  );

  const nodeWarpOutbounds = useMemo(
    () => nodeOutbounds.filter((o) => o.protocol === 'warp'),
    [nodeOutbounds],
  );

  const inboundSelectOptions = useMemo<SelectOption[]>(
    () =>
      nodeInbounds.map((i) => ({
        value: String(i.id),
        label: i.tag,
        description: `${i.protocol.toUpperCase()} :${i.listen_port} (${i.engine})`,
      })),
    [nodeInbounds],
  );

  const primaryOutboundOptions = useMemo<SelectOption[]>(
    () => [
      { value: 'direct', label: t.routing.directDefault },
      ...nodeOutbounds.map((o) => ({
        value: String(o.id),
        label: o.tag,
        description: o.protocol.toUpperCase(),
      })),
    ],
    [nodeOutbounds, t.routing.directDefault],
  );

  const warpOutboundOptions = useMemo<SelectOption[]>(
    () =>
      nodeWarpOutbounds.map((o) => ({
        value: String(o.id),
        label: o.tag,
        description: 'Cloudflare WARP',
      })),
    [nodeWarpOutbounds],
  );

  const saveMutation = useMutation({
    mutationFn: async () => {
      const payload = {
        node_id: Number(form.nodeId),
        inbound_id: Number(form.inboundId),
        outbound_id: form.outboundId !== 'direct' && form.outboundId ? Number(form.outboundId) : null,
        use_warp: form.useWarp,
        warp_outbound_id:
          form.useWarp && form.warpOutboundId ? Number(form.warpOutboundId) : null,
        warp_mode: form.warpMode,
        warp_domains: form.warpDomains,
        ip_blacklist: form.ipBlacklist,
        ip_whitelist: form.ipWhitelist,
        whitelist_mode: form.whitelistMode,
        block_private_ips: form.blockPrivateIps,
        enabled: form.enabled,
      };
      if (editing) {
        return api.updateRoutingRule(editing.id, payload);
      }
      return api.createRoutingRule(payload);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['routing'] });
      queryClient.invalidateQueries({ queryKey: ['outbounds'] });
      setModalOpen(false);
      setEditing(null);
      setFormError('');
    },
    onError: (err) => {
      setFormError(err instanceof ApiError ? err.message : 'Failed to save routing rule');
    },
  });

  const toggleMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: number; enabled: boolean }) =>
      api.updateRoutingRule(id, { enabled }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['routing'] });
      queryClient.invalidateQueries({ queryKey: ['outbounds'] });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: number) => api.deleteRoutingRule(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['routing'] });
      queryClient.invalidateQueries({ queryKey: ['outbounds'] });
    },
  });

  const openCreateModal = () => {
    const defaultNode =
      nodeFilter !== 'all' ? nodeFilter : nodes.length > 0 ? String(nodes[0].id) : '';
    const next = defaultRoutingForm(defaultNode);
    const matchingInbounds = allInbounds.filter((i) => i.node_id === Number(defaultNode));
    if (matchingInbounds.length > 0) {
      next.inboundId = String(matchingInbounds[0].id);
    }
    const matchingWarp = allOutbounds.filter(
      (o) => o.node_id === Number(defaultNode) && o.protocol === 'warp',
    );
    if (matchingWarp.length > 0) {
      next.warpOutboundId = String(matchingWarp[0].id);
    }
    setEditing(null);
    setForm(next);
    setFormError('');
    setDomainInput('');
    setBlacklistInput('');
    setBlacklistErr('');
    setWhitelistInput('');
    setWhitelistErr('');
    setModalOpen(true);
  };

  const openEditModal = (rule: RoutingRule) => {
    setEditing(rule);
    setForm({
      nodeId: String(rule.node_id),
      inboundId: String(rule.inbound_id),
      outboundId: rule.outbound_id ? String(rule.outbound_id) : 'direct',
      useWarp: rule.use_warp,
      warpOutboundId: rule.warp_outbound_id ? String(rule.warp_outbound_id) : '',
      warpMode: rule.warp_mode || 'all',
      warpDomains: rule.warp_domains ?? [],
      ipBlacklist: rule.ip_blacklist ?? [],
      ipWhitelist: rule.ip_whitelist ?? [],
      whitelistMode: rule.whitelist_mode || 'direct_bypass',
      blockPrivateIps: rule.block_private_ips,
      enabled: rule.enabled,
    });
    setFormError('');
    setDomainInput('');
    setBlacklistInput('');
    setBlacklistErr('');
    setWhitelistInput('');
    setWhitelistErr('');
    setModalOpen(true);
  };

  const handleNodeChange = (nextNodeId: string) => {
    const num = Number(nextNodeId);
    const firstInbound = allInbounds.find((i) => i.node_id === num);
    const firstWarp = allOutbounds.find((o) => o.node_id === num && o.protocol === 'warp');
    setForm((prev) => ({
      ...prev,
      nodeId: nextNodeId,
      inboundId: firstInbound ? String(firstInbound.id) : '',
      outboundId: 'direct',
      warpOutboundId: firstWarp ? String(firstWarp.id) : '',
    }));
  };

  const addDomainTag = (val: string) => {
    const clean = val.trim();
    if (!clean) return;
    setForm((prev) =>
      prev.warpDomains.includes(clean)
        ? prev
        : { ...prev, warpDomains: [...prev.warpDomains, clean] },
    );
    setDomainInput('');
  };

  const addBlacklistTag = (val: string) => {
    const clean = val.trim();
    if (!clean) return;
    if (!isValidIPOrCIDR(clean)) {
      setBlacklistErr(t.routing.invalidCidr);
      return;
    }
    setBlacklistErr('');
    setForm((prev) =>
      prev.ipBlacklist.includes(clean)
        ? prev
        : { ...prev, ipBlacklist: [...prev.ipBlacklist, clean] },
    );
    setBlacklistInput('');
  };

  const addWhitelistTag = (val: string) => {
    const clean = val.trim();
    if (!clean) return;
    if (!isValidIPOrCIDR(clean)) {
      setWhitelistErr(t.routing.invalidCidr);
      return;
    }
    setWhitelistErr('');
    setForm((prev) =>
      prev.ipWhitelist.includes(clean)
        ? prev
        : { ...prev, ipWhitelist: [...prev.ipWhitelist, clean] },
    );
    setWhitelistInput('');
  };

  const executionSteps = useMemo(() => {
    const steps: Array<{ label: string; active: boolean }> = [
      { label: `1. ${t.routing.stepBlockPrivate}`, active: form.blockPrivateIps },
      { label: `2. ${t.routing.stepBlacklist}`, active: form.ipBlacklist.length > 0 },
      {
        label:
          form.whitelistMode === 'strict_allow_only'
            ? `3. ${t.routing.stepWhitelistStrict}`
            : `3. ${t.routing.stepWhitelistDirect}`,
        active: form.ipWhitelist.length > 0,
      },
      {
        label: `4. ${t.routing.stepWarp}`,
        active: form.useWarp && Boolean(form.warpOutboundId),
      },
      {
        label: `5. ${t.routing.stepOutbound}`,
        active: form.outboundId !== 'direct' && Boolean(form.outboundId),
      },
      { label: `6. ${t.routing.stepDefaultDirect}`, active: true },
    ];
    return steps;
  }, [form, t.routing]);

  return (
    <div className="space-y-5">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-lg font-semibold text-ink">{t.routing.title}</h1>
          <p className="mt-0.5 text-xs text-inkMuted">{t.routing.subtitle}</p>
        </div>
        <div className="flex items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            onClick={() => queryClient.invalidateQueries({ queryKey: ['routing'] })}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            {t.refresh}
          </Button>
          {canMutate && (
            <Button size="sm" onClick={openCreateModal} disabled={allInbounds.length === 0}>
              <Plus className="h-3.5 w-3.5" />
              {t.routing.addRule}
            </Button>
          )}
        </div>
      </div>

      <div className="flex items-start gap-2.5 rounded-lg border border-emerald-500/25 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-700 dark:text-emerald-300">
        <Info className="mt-0.5 h-4 w-4 shrink-0" />
        <span>{t.routing.isolationBanner}</span>
      </div>

      <Card className="p-3.5">
        <div className="w-full md:w-64">
          <Select
            value={nodeFilter}
            onChange={setNodeFilter}
            options={nodeFilterOptions}
            placeholder={t.outbounds.allNodes}
          />
        </div>
      </Card>

      {routingQuery.isLoading ? (
        <Card className="p-8 text-center text-xs text-inkMuted">{t.loading}</Card>
      ) : rules.length === 0 ? (
        <Card className="p-10 text-center">
          <GitBranch className="mx-auto mb-2.5 h-8 w-8 text-inkMuted/60" />
          <p className="text-sm text-inkSecondary">{t.routing.empty}</p>
        </Card>
      ) : (
        <div className="space-y-3">
          {rules.map((rule) => {
            const isKernelWG = rule.inbound_engine === 'kernel_wg';
            const destLabel =
              rule.use_warp && rule.warp_outbound_tag
                ? `WARP: ${rule.warp_outbound_tag}${rule.warp_mode === 'domains_only' ? ` (${rule.warp_domains.length})` : ''}`
                : rule.outbound_tag
                  ? `${rule.outbound_tag} (${(rule.outbound_protocol || '').toUpperCase()})`
                  : t.routing.directDefault;

            return (
              <Card key={rule.id} className="p-4">
                <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
                  <div className="flex flex-1 flex-wrap items-center gap-3">
                    <div className="min-w-[180px] rounded-lg border border-hairline bg-panel px-3 py-2">
                      <div className="flex items-center gap-1.5 text-[10px] uppercase tracking-wider text-inkMuted">
                        <Server className="h-3 w-3" />
                        <span>{rule.node_name || `#${rule.node_id}`}</span>
                      </div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-1.5">
                        <span className="font-mono text-xs font-semibold text-ink">
                          {rule.inbound_tag || `#${rule.inbound_id}`}
                        </span>
                        {rule.inbound_protocol && (
                          <Badge tone="neutral">{rule.inbound_protocol.toUpperCase()}</Badge>
                        )}
                        {isKernelWG && (
                          <Badge tone="amber">
                            <Cpu className="h-3 w-3" />
                            {t.routing.kernelPbrBridge}
                          </Badge>
                        )}
                      </div>
                    </div>

                    <ArrowRight className="h-4 w-4 shrink-0 text-inkMuted rtl:rotate-180" />

                    <div className="min-w-[180px] rounded-lg border border-hairline bg-panel px-3 py-2">
                      <div className="text-[10px] uppercase tracking-wider text-inkMuted">
                        {t.routing.targetDestination}
                      </div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-1.5">
                        {rule.use_warp && rule.warp_outbound_tag ? (
                          <Badge tone="amber">
                            <Cloud className="h-3 w-3" />
                            {destLabel}
                          </Badge>
                        ) : rule.outbound_tag ? (
                          <Badge tone="emerald">{destLabel}</Badge>
                        ) : (
                          <Badge tone="neutral">{destLabel}</Badge>
                        )}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      {rule.block_private_ips && (
                        <Badge tone="neutral">
                          <ShieldAlert className="h-3 w-3" />
                          {t.routing.privateBlockedBadge}
                        </Badge>
                      )}
                      {rule.ip_blacklist.length > 0 && (
                        <Badge tone="rose">
                          {t.routing.blacklistBadge}: {rule.ip_blacklist.length}
                        </Badge>
                      )}
                      {rule.ip_whitelist.length > 0 && (
                        <Badge tone="emerald">
                          <ShieldCheck className="h-3 w-3" />
                          {t.routing.whitelistBadge}: {rule.ip_whitelist.length}
                        </Badge>
                      )}
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center justify-end gap-2.5 border-t border-hairline pt-2.5 lg:border-t-0 lg:pt-0">
                    {canMutate && (
                      <>
                        <Switch
                          checked={rule.enabled}
                          onChange={(checked) =>
                            toggleMutation.mutate({ id: rule.id, enabled: checked })
                          }
                        />
                        <Button variant="secondary" size="sm" onClick={() => openEditModal(rule)}>
                          <Pencil className="h-3.5 w-3.5" />
                          {t.edit}
                        </Button>
                        <Button
                          variant="danger"
                          size="sm"
                          onClick={() => {
                            if (window.confirm(t.routing.deleteConfirm)) {
                              deleteMutation.mutate(rule.id);
                            }
                          }}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </>
                    )}
                  </div>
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
        title={editing ? t.routing.editRule : t.routing.addRule}
        footer={
          <>
            <Button variant="secondary" size="sm" onClick={() => setModalOpen(false)}>
              {t.cancel}
            </Button>
            <Button
              size="sm"
              disabled={saveMutation.isPending || !form.nodeId || !form.inboundId}
              onClick={() => saveMutation.mutate()}
            >
              {editing ? t.saveChanges : t.create}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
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
                onChange={handleNodeChange}
                options={modalNodeOptions}
                disabled={Boolean(editing)}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.routing.sourceInbound}
              </label>
              <Select
                value={form.inboundId}
                onChange={(v) => setForm((prev) => ({ ...prev, inboundId: v }))}
                options={inboundSelectOptions}
                disabled={Boolean(editing) || inboundSelectOptions.length === 0}
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.routing.primaryOutbound}
              </label>
              <Select
                value={form.outboundId}
                onChange={(v) => setForm((prev) => ({ ...prev, outboundId: v }))}
                options={primaryOutboundOptions}
              />
            </div>
            <div className="flex items-end pb-1">
              <Switch
                checked={form.enabled}
                onChange={(v) => setForm((prev) => ({ ...prev, enabled: v }))}
                label={t.enabled}
              />
            </div>
          </div>

          <div className="space-y-3 rounded-lg border border-hairline bg-panel p-3.5">
            <div className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-1.5 text-xs font-semibold text-ink">
                <Cloud className="h-4 w-4 text-amber-500" />
                {t.routing.warpSection}
              </span>
              <Switch
                checked={form.useWarp}
                onChange={(v) => setForm((prev) => ({ ...prev, useWarp: v }))}
                label={t.routing.routeThroughWarp}
              />
            </div>

            {form.useWarp && (
              <div className="space-y-3 pt-1">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.routing.selectWarpOutbound}
                  </label>
                  <Select
                    value={form.warpOutboundId}
                    onChange={(v) => setForm((prev) => ({ ...prev, warpOutboundId: v }))}
                    options={warpOutboundOptions}
                    placeholder={t.routing.noWarpOutbounds}
                    disabled={warpOutboundOptions.length === 0}
                  />
                </div>

                <div>
                  <SegmentedControl
                    value={form.warpMode}
                    onChange={(v) => setForm((prev) => ({ ...prev, warpMode: v as WARPMode }))}
                    options={[
                      { value: 'all', label: t.routing.warpModeAll },
                      { value: 'domains_only', label: t.routing.warpModeDomains },
                    ]}
                  />
                </div>

                {form.warpMode === 'domains_only' && (
                  <div className="space-y-2">
                    <label className="block text-xs font-medium text-inkSecondary">
                      {t.routing.warpDomainsLabel}
                    </label>
                    <div className="flex gap-2">
                      <Input
                        dir="ltr"
                        className="font-mono text-xs"
                        value={domainInput}
                        onChange={(e) => setDomainInput(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') {
                            e.preventDefault();
                            addDomainTag(domainInput);
                          }
                        }}
                        placeholder={t.routing.warpDomainsPlaceholder}
                      />
                      <Button
                        type="button"
                        variant="secondary"
                        size="sm"
                        onClick={() => addDomainTag(domainInput)}
                      >
                        {t.routing.addTag}
                      </Button>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[11px] text-inkMuted">{t.routing.presets}:</span>
                      {WARP_DOMAIN_PRESETS.map((d) => (
                        <button
                          key={d}
                          type="button"
                          onClick={() => addDomainTag(d)}
                          className="rounded border border-hairline bg-subtle px-2 py-0.5 font-mono text-[11px] text-inkSecondary transition-colors hover:border-accent hover:text-ink"
                        >
                          + {d}
                        </button>
                      ))}
                    </div>
                    {form.warpDomains.length > 0 && (
                      <div className="flex flex-wrap gap-1.5 pt-1">
                        {form.warpDomains.map((d) => (
                          <span
                            key={d}
                            dir="ltr"
                            className="inline-flex items-center gap-1 rounded-md border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 font-mono text-[11px] text-amber-600 dark:text-amber-300"
                          >
                            {d}
                            <button
                              type="button"
                              onClick={() =>
                                setForm((prev) => ({
                                  ...prev,
                                  warpDomains: prev.warpDomains.filter((x) => x !== d),
                                }))
                              }
                            >
                              <X className="h-3 w-3" />
                            </button>
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>

          <div className="space-y-3.5 rounded-lg border border-hairline bg-panel p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-semibold text-ink">{t.routing.ipFiltersSection}</span>
              <Switch
                checked={form.blockPrivateIps}
                onChange={(v) => setForm((prev) => ({ ...prev, blockPrivateIps: v }))}
                label={t.routing.blockPrivateIps}
              />
            </div>

            <div className="space-y-2">
              <label className="block text-xs font-medium text-inkSecondary">
                {t.routing.ipBlacklist}
              </label>
              <div className="flex gap-2">
                <Input
                  dir="ltr"
                  className="font-mono text-xs"
                  value={blacklistInput}
                  onChange={(e) => {
                    setBlacklistInput(e.target.value);
                    if (blacklistErr) setBlacklistErr('');
                  }}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      addBlacklistTag(blacklistInput);
                    }
                  }}
                  placeholder={t.routing.ipInputPlaceholder}
                />
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() => addBlacklistTag(blacklistInput)}
                >
                  {t.routing.addTag}
                </Button>
              </div>
              {blacklistErr && <p className="text-[11px] text-rose-500">{blacklistErr}</p>}
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] text-inkMuted">{t.routing.presets}:</span>
                {IP_BLACKLIST_PRESETS.map((cidr) => (
                  <button
                    key={cidr}
                    type="button"
                    onClick={() => addBlacklistTag(cidr)}
                    className="rounded border border-hairline bg-subtle px-2 py-0.5 font-mono text-[11px] text-inkSecondary transition-colors hover:border-rose-500/50 hover:text-ink"
                  >
                    + {cidr}
                  </button>
                ))}
              </div>
              {form.ipBlacklist.length > 0 && (
                <div className="flex flex-wrap gap-1.5 pt-1">
                  {form.ipBlacklist.map((cidr) => (
                    <span
                      key={cidr}
                      dir="ltr"
                      className="inline-flex items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 font-mono text-[11px] text-rose-600 dark:text-rose-300"
                    >
                      {cidr}
                      <button
                        type="button"
                        onClick={() =>
                          setForm((prev) => ({
                            ...prev,
                            ipBlacklist: prev.ipBlacklist.filter((x) => x !== cidr),
                          }))
                        }
                      >
                        <X className="h-3 w-3" />
                      </button>
                    </span>
                  ))}
                </div>
              )}
            </div>

            <div className="space-y-2 border-t border-hairline pt-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label className="text-xs font-medium text-inkSecondary">
                  {t.routing.ipWhitelist}
                </label>
                <SegmentedControl
                  value={form.whitelistMode}
                  onChange={(v) =>
                    setForm((prev) => ({ ...prev, whitelistMode: v as WhitelistMode }))
                  }
                  options={[
                    { value: 'direct_bypass', label: t.routing.whitelistDirectBypass },
                    { value: 'strict_allow_only', label: t.routing.whitelistStrictAllow },
                  ]}
                />
              </div>
              <p className="text-[11px] text-inkMuted">
                {form.whitelistMode === 'strict_allow_only'
                  ? t.routing.whitelistStrictDesc
                  : t.routing.whitelistDirectDesc}
              </p>
              <div className="flex gap-2">
                <Input
                  dir="ltr"
                  className="font-mono text-xs"
                  value={whitelistInput}
                  onChange={(e) => {
                    setWhitelistInput(e.target.value);
                    if (whitelistErr) setWhitelistErr('');
                  }}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      addWhitelistTag(whitelistInput);
                    }
                  }}
                  placeholder={t.routing.ipInputPlaceholder}
                />
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() => addWhitelistTag(whitelistInput)}
                >
                  {t.routing.addTag}
                </Button>
              </div>
              {whitelistErr && <p className="text-[11px] text-rose-500">{whitelistErr}</p>}
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] text-inkMuted">{t.routing.presets}:</span>
                {IP_WHITELIST_PRESETS.map((cidr) => (
                  <button
                    key={cidr}
                    type="button"
                    onClick={() => addWhitelistTag(cidr)}
                    className="rounded border border-hairline bg-subtle px-2 py-0.5 font-mono text-[11px] text-inkSecondary transition-colors hover:border-emerald-500/50 hover:text-ink"
                  >
                    + {cidr}
                  </button>
                ))}
              </div>
              {form.ipWhitelist.length > 0 && (
                <div className="flex flex-wrap gap-1.5 pt-1">
                  {form.ipWhitelist.map((cidr) => (
                    <span
                      key={cidr}
                      dir="ltr"
                      className="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-700 dark:text-emerald-300"
                    >
                      {cidr}
                      <button
                        type="button"
                        onClick={() =>
                          setForm((prev) => ({
                            ...prev,
                            ipWhitelist: prev.ipWhitelist.filter((x) => x !== cidr),
                          }))
                        }
                      >
                        <X className="h-3 w-3" />
                      </button>
                    </span>
                  ))}
                </div>
              )}
            </div>
          </div>

          <div className="rounded-lg border border-hairline bg-subtle p-3">
            <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-inkMuted">
              {t.routing.executionOrderTitle}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              {executionSteps.map((step, idx) => (
                <React.Fragment key={step.label}>
                  <Badge tone={step.active ? 'emerald' : 'neutral'}>{step.label}</Badge>
                  {idx < executionSteps.length - 1 && (
                    <ArrowRight className="h-3 w-3 text-inkMuted rtl:rotate-180" />
                  )}
                </React.Fragment>
              ))}
            </div>
          </div>
        </div>
      </Modal>
    </div>
  );
}
