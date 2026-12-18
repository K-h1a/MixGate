import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowLeft,
  CheckCircle2,
  Globe,
  Loader2,
  Network,
  Shield,
  Sparkles,
  Wand2,
  Zap,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { useI18n } from '../i18n/I18nContext';
import type {
  AutoConfigApplyResponse,
  AutoConfigPlan,
  AutoConfigProfile,
  TunnelMode,
} from '../types';
import { Badge, Button, Input, Modal, UnitInput } from './ui/Primitives';
import { Select, type SelectOption } from './ui/Select';
import { Switch } from './ui/Controls';

interface AutoConfigModalProps {
  open: boolean;
  onClose: () => void;
}

export function AutoConfigModal({ open, onClose }: AutoConfigModalProps) {
  const { t } = useI18n();
  const queryClient = useQueryClient();

  const [step, setStep] = useState<'select' | 'review' | 'done'>('select');
  const [foreignNodeId, setForeignNodeId] = useState('');
  const [iranNodeId, setIranNodeId] = useState('');
  const [profile, setProfile] = useState<AutoConfigProfile>('amneziawg');
  const [plan, setPlan] = useState<AutoConfigPlan | null>(null);
  const [applied, setApplied] = useState<AutoConfigApplyResponse | null>(null);
  const [error, setError] = useState('');

  const [primaryPort, setPrimaryPort] = useState('');
  const [secondaryPort, setSecondaryPort] = useState('');
  const [tunnelListenPort, setTunnelListenPort] = useState('');
  const [tunnelMode, setTunnelMode] = useState<TunnelMode>('tcpmux');
  const [mtu, setMtu] = useState('1380');
  const [dns, setDns] = useState('1.1.1.1, 8.8.8.8');
  const [realitySni, setRealitySni] = useState('www.microsoft.com');
  const [autoCreateHost, setAutoCreateHost] = useState(true);

  const nodesQuery = useQuery({
    queryKey: ['nodes'],
    queryFn: api.listNodes,
    enabled: open,
  });

  const nodes = nodesQuery.data?.nodes ?? [];
  const foreignNodes = useMemo(
    () => nodes.filter((n) => n.node_role !== 'mixel'),
    [nodes],
  );
  const mixelNodes = useMemo(
    () => nodes.filter((n) => n.node_role === 'mixel'),
    [nodes],
  );

  useEffect(() => {
    if (open && !foreignNodeId && foreignNodes.length > 0) {
      setForeignNodeId(String(foreignNodes[0].id));
    }
  }, [open, foreignNodeId, foreignNodes]);

  useEffect(() => {
    if (!open) {
      setStep('select');
      setPlan(null);
      setApplied(null);
      setError('');
    }
  }, [open]);

  const foreignOptions: SelectOption[] = useMemo(
    () =>
      foreignNodes.map((n) => ({
        value: String(n.id),
        label: `${n.name} (${n.host})`,
        description: n.status === 'online' ? t.online : t.offline,
      })),
    [foreignNodes, t],
  );

  const iranOptions: SelectOption[] = useMemo(
    () => [
      { value: '', label: t.autoconfig.directNoTunnel },
      ...mixelNodes.map((n) => ({
        value: String(n.id),
        label: `${n.name} (${n.host})`,
        description: n.status === 'online' ? t.online : t.offline,
      })),
    ],
    [mixelNodes, t],
  );

  const tunnelModeOptions: SelectOption[] = [
    { value: 'tcpmux', label: t.nodes.modeTcpMux },
    { value: 'tcp', label: t.nodes.modeTcp },
    { value: 'wssmux', label: t.nodes.modeWssMux },
    { value: 'stealth', label: t.nodes.modeStealth },
    { value: 'udp_quic', label: 'QUIC (UDP)' },
    { value: 'udp_kcp', label: t.nodes.modeUdpKcp },
    { value: 'direct', label: t.nodes.modeUdpDirect },
  ];

  const analyzeMutation = useMutation({
    mutationFn: api.autoConfigAnalyze,
    onSuccess: (res) => {
      const p = res.plan;
      setPlan(p);
      setPrimaryPort(String(p.recommended_inbounds[0]?.listen_port ?? ''));
      setSecondaryPort(String(p.recommended_inbounds[1]?.listen_port ?? ''));
      setMtu(String(p.optimal_mtu));
      setDns(p.fastest_dns.join(', '));
      const vlessInb = p.recommended_inbounds.find((i) => i.protocol === 'vless');
      if (vlessInb?.reality_sni) {
        setRealitySni(vlessInb.reality_sni);
      }
      if (p.recommended_tunnel) {
        setTunnelListenPort(String(p.recommended_tunnel.listen_port));
        setTunnelMode(p.recommended_tunnel.mode);
      }
      setError('');
      setStep('review');
    },
    onError: (err) => setError(err instanceof ApiError ? err.message : 'Failed to analyze setup'),
  });

  const applyMutation = useMutation({
    mutationFn: api.autoConfigApply,
    onSuccess: (res) => {
      setApplied(res);
      setError('');
      setStep('done');
      queryClient.invalidateQueries({ queryKey: ['inbounds'] });
      queryClient.invalidateQueries({ queryKey: ['tunnels'] });
      queryClient.invalidateQueries({ queryKey: ['hosts'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    },
    onError: (err) => setError(err instanceof ApiError ? err.message : 'Failed to apply configuration'),
  });

  const profiles: { id: AutoConfigProfile; title: string; desc: string; icon: typeof Zap }[] = [
    {
      id: 'kernel_wireguard',
      title: t.autoconfig.profKernelWg,
      desc: t.autoconfig.profKernelWgDesc,
      icon: Zap,
    },
    {
      id: 'amneziawg',
      title: t.autoconfig.profAmneziaWg,
      desc: t.autoconfig.profAmneziaWgDesc,
      icon: Shield,
    },
    {
      id: 'vless_reality',
      title: t.autoconfig.profVlessReality,
      desc: t.autoconfig.profVlessRealityDesc,
      icon: Globe,
    },
    {
      id: 'hybrid_wg_reality',
      title: t.autoconfig.profHybrid,
      desc: t.autoconfig.profHybridDesc,
      icon: Network,
    },
  ];

  const handleAnalyze = () => {
    if (!foreignNodeId) {
      setError('Please select a Foreign VPN Server');
      return;
    }
    setError('');
    analyzeMutation.mutate({
      foreign_node_id: Number(foreignNodeId),
      iran_node_id: iranNodeId ? Number(iranNodeId) : null,
      desired_profile: profile,
    });
  };

  const handleApply = () => {
    if (!foreignNodeId) return;
    setError('');
    applyMutation.mutate({
      foreign_node_id: Number(foreignNodeId),
      iran_node_id: iranNodeId ? Number(iranNodeId) : null,
      desired_profile: profile,
      primary_port: primaryPort ? Number(primaryPort) : undefined,
      secondary_port: secondaryPort ? Number(secondaryPort) : undefined,
      tunnel_listen_port: tunnelListenPort ? Number(tunnelListenPort) : undefined,
      tunnel_mode: iranNodeId ? tunnelMode : undefined,
      mtu: mtu ? Number(mtu) : undefined,
      dns: dns.trim() || undefined,
      reality_sni: realitySni.trim() || undefined,
      auto_create_host: autoCreateHost,
    });
  };

  const footer = (
    <div className="flex w-full items-center justify-between gap-2">
      <div>
        {step === 'review' && (
          <Button variant="secondary" size="sm" onClick={() => setStep('select')}>
            <ArrowLeft className="h-3.5 w-3.5 rtl:rotate-180" />
            {t.autoconfig.backBtn}
          </Button>
        )}
      </div>
      <div className="flex items-center gap-2">
        {step !== 'done' && (
          <Button variant="secondary" size="sm" onClick={onClose}>
            {t.cancel}
          </Button>
        )}
        {step === 'select' && (
          <Button
            size="sm"
            onClick={handleAnalyze}
            disabled={!foreignNodeId || analyzeMutation.isPending}
          >
            {analyzeMutation.isPending ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Sparkles className="h-3.5 w-3.5" />
            )}
            {analyzeMutation.isPending ? t.autoconfig.analyzing : t.autoconfig.analyzeBtn}
          </Button>
        )}
        {step === 'review' && (
          <Button size="sm" onClick={handleApply} disabled={applyMutation.isPending}>
            {applyMutation.isPending ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Wand2 className="h-3.5 w-3.5" />
            )}
            {applyMutation.isPending ? t.autoconfig.applying : t.autoconfig.applyBtn}
          </Button>
        )}
        {step === 'done' && (
          <Button size="sm" onClick={onClose}>
            {t.close}
          </Button>
        )}
      </div>
    </div>
  );

  return (
    <Modal
      open={open}
      title={t.autoconfig.title}
      size="lg"
      footer={footer}
      onClose={onClose}
      subHeader={
        <div className="flex flex-wrap items-center gap-2 px-5 py-2.5 text-xs">
          <Badge tone={step === 'select' ? 'blue' : 'neutral'}>{t.autoconfig.stepSelect}</Badge>
          <Badge tone={step === 'review' ? 'blue' : 'neutral'}>{t.autoconfig.stepReview}</Badge>
          <Badge tone={step === 'done' ? 'emerald' : 'neutral'}>{t.autoconfig.stepDone}</Badge>
        </div>
      }
    >
      <div className="space-y-4">
        {error && (
          <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-400">
            {error}
          </div>
        )}

        {step === 'select' && (
          <div className="space-y-4">
            <p className="text-xs text-inkMuted">{t.autoconfig.subtitle}</p>

            <div className="grid gap-3.5 sm:grid-cols-2">
              <div>
                <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                  {t.autoconfig.foreignNode}
                </label>
                <Select
                  value={foreignNodeId}
                  onChange={setForeignNodeId}
                  options={foreignOptions}
                  placeholder={t.nodes.foreignNodeServer}
                />
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                  {t.autoconfig.iranRelay}
                </label>
                <Select
                  value={iranNodeId}
                  onChange={setIranNodeId}
                  options={iranOptions}
                  placeholder={t.autoconfig.directNoTunnel}
                />
              </div>
            </div>

            <div>
              <label className="mb-2 block text-xs font-medium text-inkSecondary">
                {t.autoconfig.profileLabel}
              </label>
              <div className="grid gap-2.5 sm:grid-cols-2">
                {profiles.map((item) => {
                  const Icon = item.icon;
                  const active = profile === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => setProfile(item.id)}
                      className={`flex items-start gap-3 rounded-2xl border p-3.5 text-start transition-all ${
                        active
                          ? 'border-accent bg-accent/10 shadow-sm'
                          : 'border-hairline bg-subtle hover:border-hairlineHover'
                      }`}
                    >
                      <div
                        className={`mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-xl border ${
                          active
                            ? 'border-accent/40 bg-accent/15 text-accent'
                            : 'border-hairline bg-panel text-inkMuted'
                        }`}
                      >
                        <Icon className="h-4 w-4" />
                      </div>
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-ink">{item.title}</div>
                        <div className="mt-0.5 text-[11px] text-inkMuted">{item.desc}</div>
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        )}

        {step === 'review' && plan && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-emerald-500/25 bg-emerald-500/5 px-3 py-2 text-xs">
              <span className="font-medium text-ink">
                {plan.foreign_node_name}
                {plan.iran_node_name ? `  ←  ${plan.iran_node_name}` : ''}
              </span>
              <Badge tone="emerald">
                {t.autoconfig.probeSource}: {plan.probe_source}
              </Badge>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.autoconfig.bestPort}
                </label>
                <Input
                  dir="ltr"
                  type="number"
                  value={primaryPort}
                  onChange={(e) => setPrimaryPort(e.target.value)}
                />
              </div>

              {plan.recommended_inbounds.length > 1 && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.autoconfig.secondaryPort}
                  </label>
                  <Input
                    dir="ltr"
                    type="number"
                    value={secondaryPort}
                    onChange={(e) => setSecondaryPort(e.target.value)}
                  />
                </div>
              )}

              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.autoconfig.optimalMtu}
                </label>
                <UnitInput
                  dir="ltr"
                  type="number"
                  unit="B"
                  value={mtu}
                  onChange={(e) => setMtu(e.target.value)}
                />
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.autoconfig.fastestDns}
                </label>
                <Input dir="ltr" value={dns} onChange={(e) => setDns(e.target.value)} />
              </div>

              {(profile === 'vless_reality' || profile === 'hybrid_wg_reality') && (
                <div className="sm:col-span-2">
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.autoconfig.bestSni}
                  </label>
                  <Input
                    dir="ltr"
                    value={realitySni}
                    onChange={(e) => setRealitySni(e.target.value)}
                  />
                </div>
              )}
            </div>

            {plan.recommended_tunnel && (
              <div className="rounded-lg border border-hairline bg-subtle p-3.5 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-ink">
                    {t.autoconfig.recommendedTunnel}
                  </span>
                  {plan.recommended_tunnel.measured_rtt_ms > 0 && (
                    <Badge tone="emerald">
                      RTT {plan.recommended_tunnel.measured_rtt_ms.toFixed(1)} ms
                    </Badge>
                  )}
                </div>
                <div className="grid gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.nodes.tunnelMode}
                    </label>
                    <Select
                      value={tunnelMode}
                      onChange={(v) => setTunnelMode(v as TunnelMode)}
                      options={tunnelModeOptions}
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.autoconfig.tunnelListenPort}
                    </label>
                    <Input
                      dir="ltr"
                      type="number"
                      value={tunnelListenPort}
                      onChange={(e) => setTunnelListenPort(e.target.value)}
                    />
                  </div>
                </div>
              </div>
            )}

            <Switch
              checked={autoCreateHost}
              onChange={setAutoCreateHost}
              label={t.autoconfig.autoHostSwitch}
            />

            <div className="rounded-md border border-hairline bg-panel p-3 space-y-1.5 text-[11px] text-inkMuted">
              {Object.entries(plan.explanations).map(([k, msg]) => (
                <div key={k} className="flex items-start gap-2">
                  <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-500" />
                  <span>{msg}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        {step === 'done' && applied && (
          <div className="space-y-4">
            <div className="flex items-center gap-3 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3.5 text-xs text-emerald-700 dark:text-emerald-300">
              <CheckCircle2 className="h-5 w-5 shrink-0" />
              <span className="font-medium">{t.autoconfig.appliedSummary}</span>
            </div>

            <div className="space-y-2.5 text-xs">
              <div>
                <div className="mb-1 font-semibold text-ink">{t.autoconfig.createdInbounds}</div>
                <div className="space-y-1.5">
                  {applied.inbounds.map((inb) => (
                    <div
                      key={inb.id}
                      className="flex items-center justify-between rounded-md border border-hairline bg-subtle px-3 py-2"
                    >
                      <span className="font-medium text-ink">{inb.tag}</span>
                      <div dir="ltr" className="flex items-center gap-2 font-mono text-[11px]">
                        <Badge tone="emerald">{inb.protocol}</Badge>
                        <span className="text-inkMuted">:{inb.listen_port}</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {applied.tunnel && (
                <div>
                  <div className="mb-1 font-semibold text-ink">{t.autoconfig.createdTunnel}</div>
                  <div className="flex items-center justify-between rounded-md border border-hairline bg-subtle px-3 py-2">
                    <span className="font-medium text-ink">{applied.tunnel.name}</span>
                    <div dir="ltr" className="flex items-center gap-2 font-mono text-[11px]">
                      <Badge tone="emerald">{applied.tunnel.mode}</Badge>
                      <span className="text-inkMuted">
                        :{applied.tunnel.listen_port} → :{applied.tunnel.target_port}
                      </span>
                    </div>
                  </div>
                </div>
              )}

              {applied.hosts.length > 0 && (
                <div>
                  <div className="mb-1 font-semibold text-ink">{t.autoconfig.createdHosts}</div>
                  <div className="space-y-1.5">
                    {applied.hosts.map((h) => (
                      <div
                        key={h.id}
                        className="flex items-center justify-between rounded-md border border-hairline bg-subtle px-3 py-2"
                      >
                        <span className="text-ink">{h.remark}</span>
                        <span dir="ltr" className="font-mono text-[11px] text-emerald-600 dark:text-emerald-400">
                          {h.address}:{h.port}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </Modal>
  );
}
