import React, { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  ArrowRight,
  Check,
  ChevronDown,
  ChevronUp,
  Clock,
  Copy,
  Dice5,
  Network,
  Pencil,
  Plus,
  Radio,
  Server,
  Shield,
  Terminal,
  Trash2,
  Zap,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { useI18n } from '../i18n/I18nContext';
import { formatBytes } from '../lib/utils';
import type {
  EnrollTokenResponse,
  NodeServer,
  TunnelItem,
  TunnelMode,
  TunnelProtocol,
} from '../types';
import { Badge, Button, Card, Input, Modal, UnitInput } from '../components/ui/Primitives';
import { Select, type SelectOption } from '../components/ui/Select';
import { Accordion, SegmentedControl, Switch } from '../components/ui/Controls';
import { NodePanelsTab } from '../components/NodePanelsTab';

type NodesTab = 'servers' | 'mixel' | 'tunnels' | 'panels';

function randomPort(): number {
  return Math.floor(Math.random() * 40000) + 12000;
}

function defaultMtuForMode(mode: TunnelMode): number {
  if (mode === 'udp_direct') return 1420;
  if (mode === 'udp_reverse') return 1340;
  return 1280;
}

function isTcpInboundProtocol(proto: string): boolean {
  return ['vless', 'vmess', 'trojan', 'mtproto', 'socks5', 'http'].includes(proto);
}

function isUdpInboundProtocol(proto: string): boolean {
  return ['wireguard', 'amneziawg', 'hysteria2'].includes(proto);
}

export function NodesPage() {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<NodesTab>('servers');

  const [enrollModalOpen, setEnrollModalOpen] = useState(false);
  const [enrollTargetType, setEnrollTargetType] = useState<'node_mix' | 'mixel'>('node_mix');
  const [nodeName, setNodeName] = useState('');
  const [enrollData, setEnrollData] = useState<EnrollTokenResponse | null>(null);
  const [remainingSec, setRemainingSec] = useState(0);
  const [copied, setCopied] = useState(false);
  const [enrollError, setEnrollError] = useState('');
  const [expandedNodeErr, setExpandedNodeErr] = useState<number | null>(null);

  const [tunnelModalOpen, setTunnelModalOpen] = useState(false);
  const [editingTunnel, setEditingTunnel] = useState<TunnelItem | null>(null);
  const [tunName, setTunName] = useState('');
  const [tunIranId, setTunIranId] = useState('');
  const [tunForeignId, setTunForeignId] = useState('');
  const [tunInboundId, setTunInboundId] = useState('');
  const [tunMode, setTunMode] = useState<TunnelMode>('tcp_mux');
  const [tunProtocol, setTunProtocol] = useState<TunnelProtocol>('udp');
  const [tunListenPort, setTunListenPort] = useState('51820');
  const [tunTargetPort, setTunTargetPort] = useState('51820');
  const [tunTransportPort, setTunTransportPort] = useState('0');
  const [tunMtu, setTunMtu] = useState('1280');
  const [tunKeepalive, setTunKeepalive] = useState('25');
  const [tunMuxConns, setTunMuxConns] = useState('4');
  const [tunObfsTls, setTunObfsTls] = useState(true);
  const [tunAutoHost, setTunAutoHost] = useState(true);
  const [tunError, setTunError] = useState('');

  const nodesQuery = useQuery({
    queryKey: ['nodes'],
    queryFn: api.listNodes,
    refetchInterval: 10000,
  });

  const tunnelsQuery = useQuery({
    queryKey: ['tunnels'],
    queryFn: () => api.listTunnels(),
    refetchInterval: 10000,
  });

  const nodePanelsQuery = useQuery({
    queryKey: ['node-panels'],
    queryFn: api.listNodePanels,
    refetchInterval: 15000,
  });

  const inboundsQuery = useQuery({
    queryKey: ['inbounds'],
    queryFn: () => api.listInbounds(),
    enabled: tunnelModalOpen,
  });

  const createTokenMutation = useMutation({
    mutationFn: api.createEnrollToken,
    onSuccess: (res) => {
      setEnrollData(res);
      setEnrollError('');
    },
    onError: (err) => setEnrollError(err instanceof ApiError ? err.message : 'Failed to generate token'),
  });

  const deleteNodeMutation = useMutation({
    mutationFn: api.deleteNode,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
      queryClient.invalidateQueries({ queryKey: ['tunnels'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    },
  });

  const saveTunnelMutation = useMutation({
    mutationFn: async () => {
      const payload = {
        name: tunName.trim(),
        iran_node_id: Number(tunIranId),
        foreign_node_id: Number(tunForeignId),
        inbound_id: tunInboundId ? Number(tunInboundId) : null,
        mode: tunMode,
        protocol: tunMode === 'udp_direct' ? tunProtocol : ('udp' as TunnelProtocol),
        listen_port: Number(tunListenPort),
        target_port: Number(tunTargetPort),
        transport_port: tunMode === 'udp_direct' ? 0 : Number(tunTransportPort) || 0,
        mtu: Number(tunMtu) || defaultMtuForMode(tunMode),
        keepalive_sec: tunMode === 'udp_direct' ? 25 : Number(tunKeepalive) || 25,
        mux_conns: tunMode === 'tcp_mux' ? Number(tunMuxConns) || 4 : 4,
        obfs_tls: tunMode === 'tcp_mux' ? tunObfsTls : false,
        auto_create_host: Boolean(tunInboundId) && tunAutoHost,
      };
      if (editingTunnel) {
        return api.updateTunnel(editingTunnel.id, payload);
      }
      return api.createTunnel(payload);
    },
    onSuccess: () => {
      setTunnelModalOpen(false);
      setTunError('');
      queryClient.invalidateQueries({ queryKey: ['tunnels'] });
      queryClient.invalidateQueries({ queryKey: ['hosts'] });
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    },
    onError: (err) => setTunError(err instanceof ApiError ? err.message : 'Failed to save tunnel'),
  });

  const toggleTunnelMutation = useMutation({
    mutationFn: api.toggleTunnel,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['tunnels'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    },
  });

  const deleteTunnelMutation = useMutation({
    mutationFn: api.deleteTunnel,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['tunnels'] });
      queryClient.invalidateQueries({ queryKey: ['hosts'] });
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    },
  });

  useEffect(() => {
    if (!enrollData) {
      setRemainingSec(0);
      return;
    }
    const updateCountdown = () => {
      const diff = Math.max(0, Math.floor((new Date(enrollData.expires_at).getTime() - Date.now()) / 1000));
      setRemainingSec(diff);
    };
    updateCountdown();
    const timer = window.setInterval(updateCountdown, 1000);
    return () => window.clearInterval(timer);
  }, [enrollData]);

  const handleCopy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
    }
  };

  const formatMMSS = (sec: number) => {
    const m = Math.floor(sec / 60);
    const s = sec % 60;
    return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
  };

  const allNodes = nodesQuery.data?.nodes ?? [];
  const vpnNodes = useMemo(() => allNodes.filter((n) => n.node_role !== 'mixel'), [allNodes]);
  const mixelNodes = useMemo(() => allNodes.filter((n) => n.node_role === 'mixel'), [allNodes]);
  const tunnels = tunnelsQuery.data?.tunnels ?? [];
  const allInbounds = inboundsQuery.data?.inbounds ?? [];

  const filteredInbounds = useMemo(() => {
    if (!tunForeignId) return [];
    return allInbounds.filter((i) => String(i.node_id) === tunForeignId);
  }, [allInbounds, tunForeignId]);

  const mixelOptions: SelectOption[] = useMemo(
    () =>
      mixelNodes.map((n) => ({
        value: String(n.id),
        label: `${n.name} (${n.host})`,
        description: n.status === 'online' ? t.online : t.offline,
      })),
    [mixelNodes, t],
  );

  const foreignOptions: SelectOption[] = useMemo(
    () =>
      vpnNodes.map((n) => ({
        value: String(n.id),
        label: `${n.name} (${n.host})`,
        description: n.status === 'online' ? t.online : t.offline,
      })),
    [vpnNodes, t],
  );

  const inboundOptions: SelectOption[] = useMemo(
    () => [
      { value: '', label: t.nodes.noInboundLink },
      ...filteredInbounds.map((i) => ({
        value: String(i.id),
        label: `${i.tag} (${i.protocol.toUpperCase()} :${i.listen_port})`,
      })),
    ],
    [filteredInbounds, t],
  );

  const openEnrollModal = (role: 'node_mix' | 'mixel') => {
    setEnrollTargetType(role);
    setNodeName('');
    setEnrollData(null);
    setEnrollError('');
    setEnrollModalOpen(true);
  };

  const openCreateTunnelModal = () => {
    setEditingTunnel(null);
    setTunName('');
    setTunIranId(mixelNodes[0] ? String(mixelNodes[0].id) : '');
    setTunForeignId(vpnNodes[0] ? String(vpnNodes[0].id) : '');
    setTunInboundId('');
    setTunMode('tcp_mux');
    setTunProtocol('udp');
    const rp = String(randomPort());
    setTunListenPort(rp);
    setTunTargetPort('51820');
    setTunTransportPort('0');
    setTunMtu('1280');
    setTunKeepalive('25');
    setTunMuxConns('4');
    setTunObfsTls(true);
    setTunAutoHost(true);
    setTunError('');
    setTunnelModalOpen(true);
  };

  const openEditTunnelModal = (tun: TunnelItem) => {
    setEditingTunnel(tun);
    setTunName(tun.name);
    setTunIranId(String(tun.iran_node_id));
    setTunForeignId(String(tun.foreign_node_id));
    setTunInboundId(tun.inbound_id ? String(tun.inbound_id) : '');
    setTunMode(tun.mode);
    setTunProtocol(tun.protocol || 'udp');
    setTunListenPort(String(tun.listen_port));
    setTunTargetPort(String(tun.target_port));
    setTunTransportPort(String(tun.transport_port));
    setTunMtu(String(tun.mtu));
    setTunKeepalive(String(tun.keepalive_sec));
    setTunMuxConns(String(tun.config?.mux_conns || 4));
    setTunObfsTls(Boolean(tun.config?.obfs_tls));
    setTunAutoHost(Boolean(tun.config?.auto_host_id));
    setTunError('');
    setTunnelModalOpen(true);
  };

  const modeCards: { id: TunnelMode; title: string; desc: string; icon: typeof Zap; udpOnly: boolean }[] = [
    { id: 'udp_direct', title: t.nodes.modeUdpDirect, desc: t.nodes.modeUdpDirectDesc, icon: Zap, udpOnly: false },
    { id: 'udp_reverse', title: t.nodes.modeUdpReverse, desc: t.nodes.modeUdpReverseDesc, icon: Radio, udpOnly: true },
    { id: 'tcp_mux', title: t.nodes.modeTcpMux, desc: t.nodes.modeTcpMuxDesc, icon: Shield, udpOnly: true },
    { id: 'faketcp', title: t.nodes.modeFakeTcp, desc: t.nodes.modeFakeTcpDesc, icon: Network, udpOnly: true },
  ];

  const statusTone = (status: string): 'emerald' | 'amber' | 'rose' | 'neutral' => {
    if (status === 'up') return 'emerald';
    if (status === 'degraded') return 'amber';
    if (status === 'down') return 'rose';
    return 'neutral';
  };

  const statusLabel = (status: string) => {
    if (status === 'up') return t.info.statusUp;
    if (status === 'degraded') return t.info.statusDegraded;
    if (status === 'down') return t.info.statusDown;
    return t.info.statusPending;
  };

  const renderNodeCard = (node: NodeServer, isMixel: boolean) => {
    const expanded = expandedNodeErr === node.id;
    return (
      <Card key={node.id} className="p-4">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div
              className={`flex h-9 w-9 items-center justify-center rounded-md border ${
                isMixel
                  ? 'border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-400'
                  : 'border-emerald-500/25 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
              }`}
            >
              {isMixel ? <Network className="h-4 w-4" /> : <Server className="h-4 w-4" />}
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-sm font-semibold text-ink">{node.name}</span>
                <Badge tone={isMixel ? 'amber' : 'emerald'}>
                  {isMixel ? t.info.roleIranTunnel : t.info.roleNodeServer}
                </Badge>
              </div>
              <div dir="ltr" className="font-mono text-xs text-inkMuted">
                {node.host}
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Badge tone={node.status === 'online' ? 'emerald' : 'rose'}>
              {node.status === 'online' ? t.online : t.offline}
            </Badge>
            <Button
              size="sm"
              variant="danger"
              onClick={() => {
                if (window.confirm(`${t.nodes.revokeConfirm} "${node.name}"?`)) {
                  deleteNodeMutation.mutate(node.id);
                }
              }}
            >
              <Trash2 className="h-3.5 w-3.5" />
            </Button>
          </div>
        </div>

        <div className="mt-3.5 grid grid-cols-3 gap-2 rounded-md border border-hairline bg-subtle p-2.5 text-xs">
          <div>
            <div className="text-inkMuted">{t.info.cpu}</div>
            <div dir="ltr" className="font-mono font-semibold text-ink">
              {Math.round(node.cpu_usage)}%
            </div>
          </div>
          <div>
            <div className="text-inkMuted">{t.info.ram}</div>
            <div dir="ltr" className="font-mono font-semibold text-ink">
              {Math.round(node.ram_usage)}%
            </div>
          </div>
          <div>
            <div className="text-inkMuted">
              {isMixel ? t.nodes.activeTunnels : t.info.netSpeed}
            </div>
            <div dir="ltr" className="font-mono text-[11px] font-semibold text-inkSecondary">
              {isMixel ? String(node.active_tunnels ?? 0) : `↓${formatBytes(node.net_rx_rate)}/s`}
            </div>
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-[11px] text-inkMuted">
          <span>
            {t.nodes.version}:{' '}
            <code dir="ltr" className="font-mono text-inkSecondary">
              {node.agent_version || '-'}
            </code>
          </span>
          <span>
            {t.info.lastSeen}:{' '}
            <code dir="ltr" className="font-mono text-inkSecondary">
              {node.last_seen ? new Date(node.last_seen).toLocaleTimeString() : t.info.never}
            </code>
          </span>
          <span>
            {t.nodes.fingerprint}:{' '}
            <code dir="ltr" className="font-mono text-emerald-600 dark:text-emerald-400">
              {node.cert_fingerprint ? `${node.cert_fingerprint.slice(0, 12)}...` : '-'}
            </code>
          </span>
        </div>

        {isMixel && (
          <div className="mt-2.5">
            <button
              type="button"
              onClick={() => setExpandedNodeErr(expanded ? null : node.id)}
              className="flex w-full items-center justify-between rounded-md border border-hairline bg-subtle px-3 py-1.5 text-xs text-inkSecondary hover:border-hairlineHover hover:text-ink"
            >
              <span className="flex items-center gap-1.5">
                <AlertTriangle
                  className={`h-3.5 w-3.5 ${node.error_logs.length > 0 ? 'text-amber-500' : 'text-inkMuted'}`}
                />
                {t.info.errorLogs} ({node.error_logs.length})
              </span>
              {expanded ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
            </button>
            {expanded && (
              <div
                dir="ltr"
                className="mt-2 max-h-28 overflow-y-auto rounded-md border border-hairline bg-panel p-2 font-mono text-[11px] text-inkSecondary"
              >
                {node.error_logs.length === 0 ? (
                  <div className="text-inkMuted">{t.info.noErrors}</div>
                ) : (
                  node.error_logs.map((line, idx) => (
                    <div key={idx} className="border-b border-hairline py-1 last:border-0">
                      {line}
                    </div>
                  ))
                )}
              </div>
            )}
          </div>
        )}
      </Card>
    );
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-ink">{t.nodes.title}</h1>
          <p className="mt-0.5 text-xs text-inkMuted">{t.nodes.subtitle}</p>
        </div>
        <div className="flex items-center gap-2">
          {tab === 'servers' && (
            <Button size="sm" onClick={() => openEnrollModal('node_mix')}>
              <Plus className="h-3.5 w-3.5" />
              {t.nodes.addNode}
            </Button>
          )}
          {tab === 'mixel' && (
            <Button size="sm" onClick={() => openEnrollModal('mixel')}>
              <Plus className="h-3.5 w-3.5" />
              {t.nodes.addMixel}
            </Button>
          )}
          {tab === 'tunnels' && (
            <Button size="sm" onClick={openCreateTunnelModal}>
              <Plus className="h-3.5 w-3.5" />
              {t.nodes.addTunnel}
            </Button>
          )}
        </div>
      </div>

      <div className="flex flex-wrap gap-1.5 border-b border-hairline pb-3">
        {(
          [
            ['servers', `${t.nodes.tabServers} (${vpnNodes.length})`],
            ['mixel', `${t.nodes.tabMixel} (${mixelNodes.length})`],
            ['tunnels', `${t.nodes.tabTunnels} (${tunnels.length})`],
            ['panels', `${t.nodes.tabPanels} (${(nodePanelsQuery.data?.panels ?? []).length})`],
          ] as [NodesTab, string][]
        ).map(([key, label]) => (
          <Button
            key={key}
            size="sm"
            variant={tab === key ? 'primary' : 'secondary'}
            onClick={() => setTab(key)}
          >
            {label}
          </Button>
        ))}
      </div>

      {tab === 'servers' && (
        <div className="grid gap-3.5 md:grid-cols-2">
          {vpnNodes.map((node) => renderNodeCard(node, false))}
          {vpnNodes.length === 0 && (
            <Card className="col-span-full p-8 text-center text-xs text-inkMuted">{t.info.noNodes}</Card>
          )}
        </div>
      )}

      {tab === 'mixel' && (
        <div className="grid gap-3.5 md:grid-cols-2">
          {mixelNodes.map((node) => renderNodeCard(node, true))}
          {mixelNodes.length === 0 && (
            <Card className="col-span-full p-8 text-center text-xs text-inkMuted">
              {t.nodes.noMixelNodes}
            </Card>
          )}
        </div>
      )}

      {tab === 'tunnels' && (
        <div className="space-y-3">
          {tunnels.map((tun) => (
            <Card key={tun.id} className="p-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <Badge tone={statusTone(tun.status)}>{statusLabel(tun.status)}</Badge>
                  <span className="text-sm font-semibold text-ink">{tun.name}</span>
                  {tun.inbound_tag && (
                    <Badge tone="neutral">
                      {tun.inbound_tag} ({tun.inbound_protocol})
                    </Badge>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  <Switch
                    checked={tun.enabled}
                    onChange={() => toggleTunnelMutation.mutate(tun.id)}
                  />
                  <Button size="sm" variant="secondary" onClick={() => openEditTunnelModal(tun)}>
                    <Pencil className="h-3.5 w-3.5" />
                  </Button>
                  <Button
                    size="sm"
                    variant="danger"
                    onClick={() => {
                      if (window.confirm(`${t.nodes.deleteTunnelConfirm} "${tun.name}"?`)) {
                        deleteTunnelMutation.mutate(tun.id);
                      }
                    }}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              </div>

              <div
                dir="ltr"
                className="mt-3 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-hairline bg-subtle px-3.5 py-2.5 font-mono text-xs"
              >
                <div className="flex items-center gap-2">
                  <span className="font-semibold text-amber-600 dark:text-amber-400">
                    {tun.iran_node_name || `#${tun.iran_node_id}`}
                  </span>
                  <span className="text-inkMuted">:{tun.listen_port}</span>
                </div>

                <div className="flex flex-wrap items-center gap-2 text-[11px]">
                  <span className="text-inkMuted">──[</span>
                  <Badge tone="emerald">{tun.mode}</Badge>
                  <span className="text-inkSecondary">{tun.latency_ms.toFixed(1)} ms</span>
                  <span className="text-inkMuted">|</span>
                  <span
                    className={
                      tun.packet_loss >= 20
                        ? 'text-rose-600 dark:text-rose-400 font-semibold'
                        : 'text-inkSecondary'
                    }
                  >
                    {tun.packet_loss.toFixed(0)}% loss
                  </span>
                  <span className="text-inkMuted">|</span>
                  <span className="text-inkMuted">
                    ↓{formatBytes(tun.rx_bytes)} ↑{formatBytes(tun.tx_bytes)}
                  </span>
                  <span className="text-inkMuted">]──</span>
                  <ArrowRight className="h-3.5 w-3.5 text-emerald-500" />
                </div>

                <div className="flex items-center gap-2">
                  <span className="font-semibold text-emerald-600 dark:text-emerald-400">
                    {tun.foreign_node_name || `#${tun.foreign_node_id}`}
                  </span>
                  <span className="text-inkMuted">:{tun.target_port}</span>
                </div>
              </div>

              <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-inkMuted">
                <div dir="ltr" className="flex flex-wrap items-center gap-3 font-mono">
                  <span>MTU: {tun.mtu}B</span>
                  <span>Keepalive: {tun.keepalive_sec}s</span>
                  <span>Transport: :{tun.transport_port}</span>
                  <span>Proto: {tun.protocol.toUpperCase()}</span>
                </div>
                {tun.last_error && (
                  <span className="text-rose-600 dark:text-rose-400">{tun.last_error}</span>
                )}
              </div>
            </Card>
          ))}
          {tunnels.length === 0 && (
            <Card className="p-8 text-center text-xs text-inkMuted">{t.nodes.noTunnels}</Card>
          )}
        </div>
      )}

      {tab === 'panels' && <NodePanelsTab />}

      <Modal
        open={enrollModalOpen}
        title={enrollTargetType === 'mixel' ? t.nodes.enrollMixelTitle : t.nodes.enrollTitle}
        onClose={() => setEnrollModalOpen(false)}
      >
        <div className="space-y-4">
          <p className="text-xs text-inkMuted">
            {enrollTargetType === 'mixel' ? t.nodes.enrollMixelDesc : t.nodes.enrollDesc}
          </p>

          {!enrollData ? (
            <form
              onSubmit={(e: React.FormEvent) => {
                e.preventDefault();
                createTokenMutation.mutate({
                  node_name: nodeName.trim(),
                  target_type: enrollTargetType,
                });
              }}
              className="space-y-4"
            >
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.nodes.nodeName}
                </label>
                <Input
                  required
                  dir="ltr"
                  value={nodeName}
                  onChange={(e) => setNodeName(e.target.value)}
                  placeholder={
                    enrollTargetType === 'mixel'
                      ? t.nodes.mixelNamePlaceholder
                      : t.nodes.nodeNamePlaceholder
                  }
                />
              </div>
              {enrollError && (
                <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-400">
                  {enrollError}
                </div>
              )}
              <div className="flex justify-end gap-2">
                <Button type="button" variant="secondary" onClick={() => setEnrollModalOpen(false)}>
                  {t.cancel}
                </Button>
                <Button type="submit" disabled={createTokenMutation.isPending}>
                  <Terminal className="h-3.5 w-3.5" />
                  {createTokenMutation.isPending ? t.nodes.generating : t.nodes.generateCmd}
                </Button>
              </div>
            </form>
          ) : (
            <div className="space-y-4">
              <div className="flex items-center justify-between rounded-md border border-hairline bg-subtle px-3 py-2 text-xs">
                <span className="font-semibold text-ink">{enrollData.node_name}</span>
                <Badge tone={remainingSec > 0 ? 'amber' : 'rose'}>
                  <Clock className="h-3 w-3" />
                  {remainingSec > 0
                    ? `${t.nodes.expiresIn} ${formatMMSS(remainingSec)}`
                    : t.nodes.expired}
                </Badge>
              </div>

              <div>
                <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                  {t.nodes.installCmd}
                </label>
                <div
                  dir="ltr"
                  className="rounded-md border border-hairline bg-panel p-3 font-mono text-xs text-emerald-600 dark:text-emerald-400 break-all"
                >
                  {enrollData.command}
                </div>
              </div>

              <div className="flex justify-end gap-2">
                <Button variant="secondary" onClick={() => handleCopy(enrollData.command)}>
                  {copied ? (
                    <Check className="h-3.5 w-3.5 text-emerald-500" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  {copied ? t.copied : t.copy}
                </Button>
                <Button onClick={() => setEnrollModalOpen(false)}>{t.close}</Button>
              </div>
            </div>
          )}
        </div>
      </Modal>

      <Modal
        open={tunnelModalOpen}
        title={editingTunnel ? t.nodes.editTunnel : t.nodes.addTunnel}
        size="lg"
        onClose={() => setTunnelModalOpen(false)}
        footer={
          <div className="flex w-full justify-end gap-2">
            <Button variant="secondary" size="sm" onClick={() => setTunnelModalOpen(false)}>
              {t.cancel}
            </Button>
            <Button
              size="sm"
              disabled={saveTunnelMutation.isPending}
              onClick={() => saveTunnelMutation.mutate()}
            >
              {t.save}
            </Button>
          </div>
        }
      >
        <div className="space-y-4">
          {tunError && (
            <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-400">
              {tunError}
            </div>
          )}

          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {t.nodes.tunnelName}
            </label>
            <Input
              dir="ltr"
              value={tunName}
              onChange={(e) => setTunName(e.target.value)}
              placeholder={t.nodes.tunnelNamePlaceholder}
            />
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.nodes.iranRelayServer}
              </label>
              <Select
                value={tunIranId}
                onChange={setTunIranId}
                options={mixelOptions}
                placeholder={t.nodes.iranRelayServer}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.nodes.foreignNodeServer}
              </label>
              <Select
                value={tunForeignId}
                onChange={(v) => {
                  setTunForeignId(v);
                  setTunInboundId('');
                }}
                options={foreignOptions}
                placeholder={t.nodes.foreignNodeServer}
              />
            </div>
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {t.nodes.linkInbound}
            </label>
            <Select
              value={tunInboundId}
              onChange={(v) => {
                setTunInboundId(v);
                const found = filteredInbounds.find((i) => String(i.id) === v);
                if (found) {
                  setTunTargetPort(String(found.listen_port));
                  if (isTcpInboundProtocol(found.protocol)) {
                    setTunMode('udp_direct');
                    setTunProtocol('tcp');
                    if (!editingTunnel) {
                      setTunMtu(String(defaultMtuForMode('udp_direct')));
                    }
                  } else if (isUdpInboundProtocol(found.protocol)) {
                    setTunProtocol('udp');
                    if (!editingTunnel) {
                      setTunMtu(String(defaultMtuForMode(tunMode)));
                    }
                  }
                }
              }}
              options={inboundOptions}
              placeholder={t.nodes.noInboundLink}
            />
          </div>

          {tunInboundId && (
            <div className="rounded-md border border-emerald-500/25 bg-emerald-500/5 p-3">
              <Switch
                checked={tunAutoHost}
                onChange={setTunAutoHost}
                label={t.nodes.autoCreateHost}
                description={t.nodes.autoCreateHostDesc}
              />
            </div>
          )}

          <div>
            <label className="mb-2 block text-xs font-medium text-inkSecondary">
              {t.nodes.tunnelMode}
            </label>
            <div className="grid gap-2.5 sm:grid-cols-2">
              {modeCards.map((mc) => {
                const Icon = mc.icon;
                const active = tunMode === mc.id;
                return (
                  <button
                    key={mc.id}
                    type="button"
                    onClick={() => {
                      setTunMode(mc.id);
                      if (mc.id !== 'udp_direct') {
                        setTunProtocol('udp');
                      }
                      if (!editingTunnel) {
                        setTunMtu(String(defaultMtuForMode(mc.id)));
                      }
                    }}
                    className={`flex items-start gap-2.5 rounded-lg border p-3 text-start transition-colors ${
                      active
                        ? 'border-emerald-500 bg-emerald-500/10'
                        : 'border-hairline bg-subtle hover:border-hairlineHover'
                    }`}
                  >
                    <Icon
                      className={`mt-0.5 h-4 w-4 shrink-0 ${
                        active ? 'text-emerald-600 dark:text-emerald-400' : 'text-inkMuted'
                      }`}
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-xs font-semibold text-ink">{mc.title}</span>
                        {mc.udpOnly && (
                          <Badge tone="neutral" className="text-[10px] py-0">
                            {t.nodes.udpOnlyBadge}
                          </Badge>
                        )}
                      </div>
                      <div className="mt-0.5 text-[11px] text-inkMuted">{mc.desc}</div>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.nodes.listenPort}
              </label>
              <div className="flex gap-1.5">
                <Input
                  dir="ltr"
                  type="number"
                  value={tunListenPort}
                  onChange={(e) => setTunListenPort(e.target.value)}
                />
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  onClick={() => setTunListenPort(String(randomPort()))}
                >
                  <Dice5 className="h-3.5 w-3.5" />
                </Button>
              </div>
              <p className="mt-1 text-[11px] text-inkMuted">{t.nodes.listenPortHint}</p>
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.nodes.targetPort}
              </label>
              <Input
                dir="ltr"
                type="number"
                value={tunTargetPort}
                onChange={(e) => setTunTargetPort(e.target.value)}
              />
              <p className="mt-1 text-[11px] text-inkMuted">{t.nodes.targetPortHint}</p>
            </div>

            {tunMode !== 'udp_direct' && (
              <>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.nodes.mtu}
                  </label>
                  <UnitInput
                    dir="ltr"
                    type="number"
                    unit="B"
                    value={tunMtu}
                    onChange={(e) => setTunMtu(e.target.value)}
                  />
                  <p className="mt-1 text-[11px] text-inkMuted">{t.nodes.mtuHint}</p>
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.nodes.keepalive}
                  </label>
                  <UnitInput
                    dir="ltr"
                    type="number"
                    unit="sec"
                    value={tunKeepalive}
                    onChange={(e) => setTunKeepalive(e.target.value)}
                  />
                  <p className="mt-1 text-[11px] text-inkMuted">{t.nodes.keepaliveHint}</p>
                </div>
              </>
            )}
          </div>

          {tunMode === 'udp_direct' && (
            <div>
              <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                {t.nodes.protocol}
              </label>
              <SegmentedControl
                value={tunProtocol}
                onChange={(v) => setTunProtocol(v as TunnelProtocol)}
                options={[
                  { value: 'udp', label: 'UDP' },
                  { value: 'tcp', label: 'TCP' },
                  { value: 'both', label: 'UDP + TCP' },
                ]}
              />
            </div>
          )}

          <Accordion title={t.nodes.advancedOptions} defaultOpen={false}>
            <div className="space-y-3">
              {tunMode === 'udp_direct' ? (
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.nodes.mtu}
                  </label>
                  <UnitInput
                    dir="ltr"
                    type="number"
                    unit="B"
                    value={tunMtu}
                    onChange={(e) => setTunMtu(e.target.value)}
                  />
                  <p className="mt-1 text-[11px] text-inkMuted">{t.nodes.mtuHint}</p>
                </div>
              ) : (
                <>
                  <div className={tunMode === 'tcp_mux' ? 'grid gap-3 sm:grid-cols-2' : ''}>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">
                        {t.nodes.transportPort}
                      </label>
                      <Input
                        dir="ltr"
                        type="number"
                        value={tunTransportPort}
                        onChange={(e) => setTunTransportPort(e.target.value)}
                      />
                      <p className="mt-1 text-[11px] text-inkMuted">{t.nodes.transportPortHint}</p>
                    </div>
                    {tunMode === 'tcp_mux' && (
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">
                          {t.nodes.muxConns}
                        </label>
                        <Input
                          dir="ltr"
                          type="number"
                          min={1}
                          max={16}
                          value={tunMuxConns}
                          onChange={(e) => setTunMuxConns(e.target.value)}
                        />
                        <p className="mt-1 text-[11px] text-inkMuted">{t.nodes.muxConnsHint}</p>
                      </div>
                    )}
                  </div>

                  {tunMode === 'tcp_mux' && (
                    <Switch
                      checked={tunObfsTls}
                      onChange={setTunObfsTls}
                      label={t.nodes.obfsTls}
                    />
                  )}
                </>
              )}
            </div>
          </Accordion>
        </div>
      </Modal>
    </div>
  );
}
