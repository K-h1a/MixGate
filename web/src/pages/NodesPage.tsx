import React, { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Check,
  ChevronDown,
  ChevronUp,
  Clock,
  Copy,
  Dice5,
  DownloadCloud,
  Eye,
  EyeOff,
  Globe,
  Loader2,
  Lock,
  Network,
  Pencil,
  Plus,
  Radio,
  RotateCw,
  Server,
  Shield,
  Terminal,
  Trash2,
  Zap,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { copyToClipboard } from '../lib/clipboard';
import { useI18n } from '../i18n/I18nContext';
import { formatBytes } from '../lib/utils';
import type {
  EnrollTokenResponse,
  NodeServer,
  TunnelItem,
  TunnelMode,
  TunnelPreset,
  TunnelTestResponse,
} from '../types';
import { Badge, Button, Card, Input, Modal, UnitInput } from '../components/ui/Primitives';
import { Select, type SelectOption } from '../components/ui/Select';
import { Accordion, Switch } from '../components/ui/Controls';
import { NodePanelsTab } from '../components/NodePanelsTab';

type NodesTab = 'servers' | 'mixel' | 'tunnels' | 'panels';

function randomPort(): number {
  return Math.floor(Math.random() * 40000) + 12000;
}

function normalizeUiTunnelMode(mode: string): TunnelMode {
  switch (mode) {
    case 'tcp':
      return 'tcp';
    case 'tcpmux':
    case 'tcp_mux':
    case 'faketcp':
      return 'tcpmux';
    case 'ws':
      return 'ws';
    case 'wss':
      return 'wss';
    case 'wsmux':
      return 'wsmux';
    case 'wssmux':
      return 'wssmux';
    case 'stealth':
      return 'stealth';
    case 'udp_kcp':
    case 'udp_reverse':
      return 'udp_kcp';
    case 'direct':
    case 'udp_direct':
      return 'direct';
    default:
      return 'tcpmux';
  }
}

function formatTransportBadge(mode: string): string {
  switch (normalizeUiTunnelMode(mode)) {
    case 'tcpmux':
      return 'TCP-Mux';
    case 'tcp':
      return 'TCP';
    case 'wssmux':
      return 'WSS-Mux';
    case 'wsmux':
      return 'WS-Mux';
    case 'wss':
      return 'WSS';
    case 'ws':
      return 'WS';
    case 'stealth':
      return 'Stealth';
    case 'udp_kcp':
      return 'KCP';
    case 'direct':
      return 'Direct';
    default:
      return mode.toUpperCase();
  }
}

function defaultMtuForMode(mode: TunnelMode): number {
  const norm = normalizeUiTunnelMode(mode);
  if (norm === 'direct') return 1420;
  if (norm === 'udp_kcp') return 1340;
  return 1280;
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
  const [expandedMtlsNode, setExpandedMtlsNode] = useState<number | null>(null);
  const [revealedFp, setRevealedFp] = useState<Record<number, boolean>>({});
  const [nodeActionFeedback, setNodeActionFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const [testingTunnelId, setTestingTunnelId] = useState<number | null>(null);
  const [tunnelTestResults, setTunnelTestResults] = useState<Record<number, TunnelTestResponse>>({});

  const [tunnelModalOpen, setTunnelModalOpen] = useState(false);
  const [editingTunnel, setEditingTunnel] = useState<TunnelItem | null>(null);
  const [tunName, setTunName] = useState('');
  const [tunIranId, setTunIranId] = useState('');
  const [tunForeignId, setTunForeignId] = useState('');
  const [tunInboundId, setTunInboundId] = useState('');
  const [tunMode, setTunMode] = useState<TunnelMode>('tcpmux');
  const [tunPreset, setTunPreset] = useState<TunnelPreset>('balanced');
  const [tunCarryTcp, setTunCarryTcp] = useState(true);
  const [tunCarryUdp, setTunCarryUdp] = useState(false);
  const [tunListenPort, setTunListenPort] = useState('44300');
  const [tunTargetPort, setTunTargetPort] = useState('443');
  const [tunTransportPort, setTunTransportPort] = useState('0');
  const [tunMtu, setTunMtu] = useState('1280');
  const [tunHeartbeat, setTunHeartbeat] = useState('20');
  const [tunMuxConns, setTunMuxConns] = useState('2');
  const [tunConnPool, setTunConnPool] = useState('4');
  const [tunChanSize, setTunChanSize] = useState('256');
  const [tunNoDelay, setTunNoDelay] = useState(true);
  const [tunWsPath, setTunWsPath] = useState('');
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

  const updateNodeMutation = useMutation({
    mutationFn: (id: number) => api.updateNode(id, true),
    onSuccess: () => {
      setNodeActionFeedback({ type: 'ok', text: t.nodes.updateDispatched });
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    },
    onError: (err) =>
      setNodeActionFeedback({
        type: 'err',
        text: err instanceof ApiError ? err.message : 'Failed to dispatch update',
      }),
  });

  const updateAllMutation = useMutation({
    mutationFn: api.updateAllNodes,
    onSuccess: (res) => {
      const count = res.triggered?.length ?? 0;
      setNodeActionFeedback({
        type: 'ok',
        text: `${t.nodes.updateDispatched} (${count})`,
      });
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    },
    onError: (err) =>
      setNodeActionFeedback({
        type: 'err',
        text: err instanceof ApiError ? err.message : 'Failed to update nodes',
      }),
  });

  const restartEngineMutation = useMutation({
    mutationFn: (id: number) => api.restartNodeEngine(id, 'all'),
    onSuccess: () => {
      setNodeActionFeedback({ type: 'ok', text: t.info.engineRestartSent });
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
    },
    onError: (err) =>
      setNodeActionFeedback({
        type: 'err',
        text: err instanceof ApiError ? err.message : 'Failed to restart engine',
      }),
  });

  const saveTunnelMutation = useMutation({
    mutationFn: async () => {
      const payload = {
        name: tunName.trim(),
        iran_node_id: Number(tunIranId),
        foreign_node_id: Number(tunForeignId),
        inbound_id: tunInboundId ? Number(tunInboundId) : null,
        mode: tunMode,
        preset: tunPreset,
        carry_tcp: tunCarryTcp,
        carry_udp: tunCarryUdp,
        listen_port: Number(tunListenPort),
        target_port: Number(tunTargetPort),
        transport_port: Number(tunTransportPort) || 0,
        mtu: Number(tunMtu) || defaultMtuForMode(tunMode),
        heartbeat_sec: Number(tunHeartbeat) || 20,
        mux_conns: Number(tunMuxConns) || 2,
        connection_pool: Number(tunConnPool) || 4,
        channel_size: Number(tunChanSize) || 256,
        nodelay: tunNoDelay,
        ws_path: tunWsPath.trim() || undefined,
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

  const handleTestTunnel = async (tunnelId: number) => {
    setTestingTunnelId(tunnelId);
    try {
      const res = await api.testTunnel(tunnelId);
      setTunnelTestResults((prev) => ({ ...prev, [tunnelId]: res }));
      queryClient.invalidateQueries({ queryKey: ['tunnels'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    } catch (err) {
      setTunnelTestResults((prev) => ({
        ...prev,
        [tunnelId]: {
          reachable: false,
          target_port_open: false,
          latency_ms: 0,
          jitter_ms: 0,
          packet_loss: 100,
          error: err instanceof ApiError ? err.message : 'Link test failed',
        },
      }));
    } finally {
      setTestingTunnelId(null);
    }
  };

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
    const ok = await copyToClipboard(text);
    if (ok) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    }
  };

  const formatMMSS = (sec: number) => {
    const m = Math.floor(sec / 60);
    const s = sec % 60;
    return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
  };

  const allNodes = nodesQuery.data?.nodes ?? [];
  const masterVersion = nodesQuery.data?.master_version ?? '';
  const isNodeOutdated = (n: NodeServer) =>
    Boolean(masterVersion && !masterVersion.includes('-dev') && n.agent_version && n.agent_version !== masterVersion);
  const outdatedOnlineCount = useMemo(
    () => allNodes.filter((n) => n.status === 'online' && isNodeOutdated(n)).length,
    [allNodes, masterVersion],
  );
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

  const presetOptions: SelectOption[] = [
    { value: 'balanced', label: t.nodes.presetBalanced },
    { value: 'turbo', label: t.nodes.presetTurbo },
    { value: 'aggressive', label: t.nodes.presetAggressive },
    { value: 'throughput', label: t.nodes.presetThroughput },
  ];

  const applyPresetDefaults = (preset: TunnelPreset) => {
    setTunPreset(preset);
    if (preset === 'turbo') {
      setTunConnPool('8');
      setTunChanSize('512');
      setTunMuxConns('4');
      setTunHeartbeat('10');
      setTunNoDelay(true);
      setTunMtu('1280');
    } else if (preset === 'aggressive') {
      setTunConnPool('16');
      setTunChanSize('1024');
      setTunMuxConns('6');
      setTunHeartbeat('8');
      setTunNoDelay(true);
      setTunMtu('1240');
    } else if (preset === 'throughput') {
      setTunConnPool('8');
      setTunChanSize('1024');
      setTunMuxConns('4');
      setTunHeartbeat('25');
      setTunNoDelay(false);
      setTunMtu('1400');
    } else {
      setTunConnPool('4');
      setTunChanSize('256');
      setTunMuxConns('2');
      setTunHeartbeat('20');
      setTunNoDelay(true);
      setTunMtu('1280');
    }
  };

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
    setTunMode('tcpmux');
    applyPresetDefaults('balanced');
    setTunCarryTcp(true);
    setTunCarryUdp(false);
    setTunListenPort(String(randomPort()));
    setTunTargetPort('443');
    setTunTransportPort('0');
    setTunWsPath('');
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
    setTunMode(normalizeUiTunnelMode(tun.mode));
    setTunPreset((tun.config?.preset as TunnelPreset) || 'balanced');
    const cTcp = tun.config?.carry_tcp ?? (tun.protocol !== 'udp');
    const cUdp = tun.config?.carry_udp ?? (tun.protocol === 'udp' || tun.protocol === 'both');
    setTunCarryTcp(cTcp);
    setTunCarryUdp(cUdp);
    setTunListenPort(String(tun.listen_port));
    setTunTargetPort(String(tun.target_port));
    setTunTransportPort(String(tun.transport_port));
    setTunMtu(String(tun.mtu));
    setTunHeartbeat(String(tun.config?.heartbeat_sec || tun.keepalive_sec || 20));
    setTunMuxConns(String(tun.config?.mux_conns || 2));
    setTunConnPool(String(tun.config?.connection_pool || 4));
    setTunChanSize(String(tun.config?.channel_size || 256));
    setTunNoDelay(tun.config?.nodelay ?? true);
    setTunWsPath(tun.config?.ws_path || '');
    setTunAutoHost(Boolean(tun.config?.auto_host_id));
    setTunError('');
    setTunnelModalOpen(true);
  };

  const isWsFamily = tunMode === 'ws' || tunMode === 'wss' || tunMode === 'wsmux' || tunMode === 'wssmux';

  const modeCards: { id: TunnelMode; title: string; desc: string; icon: typeof Zap; matchWs?: boolean }[] = [
    { id: 'tcpmux', title: t.nodes.modeTcpMux, desc: t.nodes.modeTcpMuxDesc, icon: Shield },
    { id: 'tcp', title: t.nodes.modeTcp, desc: t.nodes.modeTcpDesc, icon: Zap },
    { id: 'wssmux', title: t.nodes.modeWs, desc: t.nodes.modeWssMuxDesc, icon: Globe, matchWs: true },
    { id: 'stealth', title: t.nodes.modeStealth, desc: t.nodes.modeStealthDesc, icon: Lock },
    { id: 'udp_kcp', title: t.nodes.modeUdpKcp, desc: t.nodes.modeUdpKcpDesc, icon: Radio },
    { id: 'direct', title: t.nodes.modeUdpDirect, desc: t.nodes.modeUdpDirectDesc, icon: Network },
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
    const mtlsOpen = expandedMtlsNode === node.id;
    const fpVisible = Boolean(revealedFp[node.id]);
    const outdated = isNodeOutdated(node);
    const upStatus = node.update_status || '';
    const isUpdating = upStatus === 'downloading' || upStatus === 'verifying' || upStatus === 'restarting';
    const maskedFp = node.cert_fingerprint
      ? `${node.cert_fingerprint.slice(0, 6)}••••••••••••${node.cert_fingerprint.slice(-4)}`
      : '-';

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
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-sm font-semibold text-ink">{node.name}</span>
                <Badge tone={isMixel ? 'amber' : 'emerald'}>
                  {isMixel ? t.info.roleIranTunnel : t.info.roleNodeServer}
                </Badge>
                {upStatus === 'downloading' && <Badge tone="amber">{t.nodes.updatingBadge}</Badge>}
                {upStatus === 'verifying' && <Badge tone="amber">{t.info.updateVerifying}</Badge>}
                {upStatus === 'restarting' && <Badge tone="emerald">{t.nodes.restartingBadge}</Badge>}
                {upStatus === 'failed' && <Badge tone="rose">{t.info.updateFailed}</Badge>}
                {!isUpdating && outdated && (
                  <Badge tone="amber">
                    {t.nodes.updateAvailable}: {node.agent_version} → {masterVersion}
                  </Badge>
                )}
              </div>
              <div dir="ltr" className="font-mono text-xs text-inkMuted">
                {node.host}
              </div>
            </div>
          </div>
          <div className="flex items-center gap-1.5">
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
        </div>

        {node.status === 'online' && (
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant={outdated ? 'primary' : 'secondary'}
              disabled={updateNodeMutation.isPending || isUpdating}
              onClick={() => updateNodeMutation.mutate(node.id)}
            >
              {isUpdating ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <DownloadCloud className="h-3.5 w-3.5" />
              )}
              {t.nodes.updateNow}
            </Button>
            <Button
              size="sm"
              variant="secondary"
              disabled={restartEngineMutation.isPending}
              onClick={() => restartEngineMutation.mutate(node.id)}
            >
              <RotateCw className="h-3.5 w-3.5" />
              {t.nodes.restartEngine}
            </Button>
          </div>
        )}

        <div className="mt-2.5 space-y-2">
          <button
            type="button"
            onClick={() => setExpandedMtlsNode(mtlsOpen ? null : node.id)}
            className="flex w-full items-center justify-between rounded-md border border-hairline bg-subtle px-3 py-1.5 text-xs text-inkSecondary hover:border-hairlineHover hover:text-ink"
          >
            <span className="flex items-center gap-1.5">
              <Lock className="h-3.5 w-3.5 text-emerald-500" />
              {t.nodes.mtlsDetails}
            </span>
            {mtlsOpen ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
          </button>
          {mtlsOpen && (
            <div className="rounded-md border border-hairline bg-panel p-2.5 text-[11px] space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-inkMuted">{t.nodes.fingerprint}</span>
                <div className="flex items-center gap-1.5">
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => setRevealedFp((prev) => ({ ...prev, [node.id]: !prev[node.id] }))}
                  >
                    {fpVisible ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                    {fpVisible ? t.nodes.hide : t.nodes.reveal}
                  </Button>
                  {node.cert_fingerprint && (
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => handleCopy(node.cert_fingerprint)}
                    >
                      <Copy className="h-3.5 w-3.5" />
                    </Button>
                  )}
                </div>
              </div>
              <div dir="ltr" className="break-all font-mono text-emerald-600 dark:text-emerald-400">
                {fpVisible ? node.cert_fingerprint || '-' : maskedFp}
              </div>
            </div>
          )}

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
                  <div key={idx} className="border-b border-hairline py-1 last:border-0 break-all">
                    {line}
                  </div>
                ))
              )}
            </div>
          )}
        </div>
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
        <div className="flex flex-wrap items-center gap-2">
          {outdatedOnlineCount > 0 && (
            <Button
              size="sm"
              variant="primary"
              disabled={updateAllMutation.isPending}
              onClick={() => updateAllMutation.mutate()}
            >
              {updateAllMutation.isPending ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <DownloadCloud className="h-3.5 w-3.5" />
              )}
              {t.nodes.updateAllNodes} ({outdatedOnlineCount})
            </Button>
          )}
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

      {nodeActionFeedback && (
        <div
          className={
            nodeActionFeedback.type === 'ok'
              ? 'rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2 text-xs text-emerald-700 dark:text-emerald-400'
              : 'rounded-md border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-xs text-rose-600 dark:text-rose-400'
          }
        >
          {nodeActionFeedback.text}
        </div>
      )}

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
          {tunnels.map((tun) => {
            const carryTcp = tun.config?.carry_tcp ?? (tun.protocol !== 'udp');
            const carryUdp = tun.config?.carry_udp ?? (tun.protocol === 'udp' || tun.protocol === 'both');
            const presetName = tun.config?.preset || 'balanced';
            const testRes = tunnelTestResults[tun.id];
            const isTesting = testingTunnelId === tun.id;

            return (
              <Card key={tun.id} className="p-4">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-hairline pb-2.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge tone={statusTone(tun.status)}>{statusLabel(tun.status)}</Badge>
                    <span className="text-sm font-semibold text-ink">{tun.name}</span>
                    <Badge tone="neutral">:{tun.transport_port}</Badge>
                  </div>
                  <div className="flex items-center gap-2">
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={isTesting}
                      onClick={() => handleTestTunnel(tun.id)}
                    >
                      {isTesting ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <Activity className="h-3.5 w-3.5 text-emerald-500" />
                      )}
                      {isTesting ? t.nodes.testingLink : t.nodes.testLink}
                    </Button>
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

                <div className="grid gap-3 md:grid-cols-3 md:items-center">
                  <div className="rounded-lg border border-amber-500/25 bg-amber-500/5 p-3">
                    <div className="flex items-center justify-between gap-1">
                      <span className="text-[10px] font-semibold uppercase tracking-wide text-amber-600 dark:text-amber-400">
                        {t.nodes.iranEntry}
                      </span>
                      <div className="flex items-center gap-1">
                        {carryTcp && <Badge tone="emerald">TCP</Badge>}
                        {carryUdp && <Badge tone="amber">UDP</Badge>}
                      </div>
                    </div>
                    <div className="mt-1 text-xs font-semibold text-ink">
                      {tun.iran_node_name || `#${tun.iran_node_id}`}
                    </div>
                    <div dir="ltr" className="mt-0.5 font-mono text-[11px] text-inkSecondary">
                      {tun.iran_node_host || '0.0.0.0'}:{tun.listen_port}
                    </div>
                  </div>

                  <div className="flex flex-col items-center justify-center rounded-lg border border-hairline bg-subtle p-3 text-center">
                    <div className="flex flex-wrap items-center justify-center gap-1.5">
                      <Badge tone="emerald">{formatTransportBadge(tun.mode)}</Badge>
                      <Badge tone="neutral">{presetName}</Badge>
                    </div>
                    <div dir="ltr" className="mt-2 flex flex-wrap items-center justify-center gap-2 font-mono text-[11px]">
                      <span className="text-ink font-semibold">{tun.latency_ms.toFixed(1)} ms</span>
                      <span className="text-inkMuted">·</span>
                      <span
                        className={
                          tun.packet_loss >= 20
                            ? 'font-semibold text-rose-600 dark:text-rose-400'
                            : 'text-inkSecondary'
                        }
                      >
                        {tun.packet_loss.toFixed(0)}% loss
                      </span>
                    </div>
                    <div dir="ltr" className="mt-1 flex items-center justify-center gap-3 font-mono text-[11px]">
                      <span className="text-emerald-600 dark:text-emerald-400">↓ {formatBytes(tun.rx_bytes)}</span>
                      <span className="text-sky-600 dark:text-sky-400">↑ {formatBytes(tun.tx_bytes)}</span>
                    </div>
                  </div>

                  <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/5 p-3">
                    <div className="flex items-center justify-between gap-1">
                      <span className="text-[10px] font-semibold uppercase tracking-wide text-emerald-600 dark:text-emerald-400">
                        {t.nodes.kharejExit}
                      </span>
                      {tun.inbound_tag && (
                        <Badge tone="neutral">
                          {tun.inbound_tag} ({tun.inbound_protocol})
                        </Badge>
                      )}
                    </div>
                    <div className="mt-1 flex items-center gap-1.5 text-xs font-semibold text-ink">
                      <ArrowRight className="h-3.5 w-3.5 text-emerald-500 rtl:rotate-180" />
                      <span>{tun.foreign_node_name || `#${tun.foreign_node_id}`}</span>
                    </div>
                    <div dir="ltr" className="mt-0.5 font-mono text-[11px] text-inkSecondary">
                      {tun.foreign_node_host || '127.0.0.1'}:{tun.target_port}
                    </div>
                  </div>
                </div>

                {testRes && (
                  <div
                    className={`mt-2.5 flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-1.5 text-xs ${
                      testRes.reachable && testRes.target_port_open
                        ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                        : testRes.reachable
                          ? 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300'
                          : 'border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300'
                    }`}
                  >
                    <span className="font-medium">
                      {testRes.reachable && testRes.target_port_open
                        ? t.nodes.linkOk
                        : testRes.reachable
                          ? t.nodes.linkTargetClosed
                          : t.nodes.linkFailed}
                    </span>
                    <span dir="ltr" className="font-mono text-[11px]">
                      {testRes.reachable
                        ? `${testRes.latency_ms.toFixed(1)} ms${testRes.error ? ` · ${testRes.error}` : ''}`
                        : testRes.error || testRes.detail || 'unreachable'}
                    </span>
                  </div>
                )}

                {tun.last_error && !testRes && (
                  <div className="mt-2 flex items-center gap-1.5 text-[11px] text-rose-600 dark:text-rose-400">
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                    <span dir="ltr" className="font-mono break-all">
                      {tun.last_error}
                    </span>
                  </div>
                )}
              </Card>
            );
          })}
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
                <Button
                  variant={copied ? 'primary' : 'secondary'}
                  onClick={() => handleCopy(enrollData.command)}
                >
                  {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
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
                  setTunCarryTcp(true);
                  setTunCarryUdp(isUdpInboundProtocol(found.protocol));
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
            <div className="mb-2 flex items-center justify-between gap-2">
              <label className="text-xs font-medium text-inkSecondary">{t.nodes.tunnelMode}</label>
              <Badge tone="neutral">{t.nodes.udpOnlyBadge}</Badge>
            </div>
            <div className="grid gap-2 sm:grid-cols-2">
              {modeCards.map((mc) => {
                const Icon = mc.icon;
                const active = mc.matchWs ? isWsFamily : tunMode === mc.id;
                return (
                  <button
                    key={mc.id}
                    type="button"
                    onClick={() => {
                      if (mc.matchWs) {
                        if (!isWsFamily) {
                          setTunMode('wssmux');
                        }
                      } else {
                        setTunMode(mc.id);
                      }
                      if (!editingTunnel) {
                        setTunMtu(String(defaultMtuForMode(mc.id)));
                      }
                    }}
                    className={`flex items-start gap-2.5 rounded-lg border p-2.5 text-start transition-colors ${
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
                      <div className="text-xs font-semibold text-ink">{mc.title}</div>
                      <div className="mt-0.5 text-[11px] text-inkMuted">{mc.desc}</div>
                    </div>
                  </button>
                );
              })}
            </div>
            {isWsFamily && (
              <div className="mt-2.5 flex flex-wrap items-center gap-2 rounded-md border border-hairline bg-subtle px-3 py-2">
                {(['ws', 'wss', 'wsmux', 'wssmux'] as TunnelMode[]).map((variant) => (
                  <Button
                    key={variant}
                    type="button"
                    size="sm"
                    variant={tunMode === variant ? 'primary' : 'secondary'}
                    onClick={() => setTunMode(variant)}
                  >
                    {formatTransportBadge(variant)}
                  </Button>
                ))}
              </div>
            )}
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.nodes.preset}
              </label>
              <Select
                value={tunPreset}
                onChange={(v) => applyPresetDefaults(v as TunnelPreset)}
                options={presetOptions}
              />
            </div>
            <div className="space-y-2 rounded-md border border-hairline bg-subtle p-2.5">
              <Switch
                checked={tunCarryTcp}
                onChange={setTunCarryTcp}
                label={t.nodes.carryTcp}
                description={t.nodes.carryTcpHint}
              />
              <Switch
                checked={tunCarryUdp}
                onChange={setTunCarryUdp}
                label={t.nodes.carryUdp}
                description={t.nodes.carryUdpHint}
              />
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
          </div>

          <Accordion title={t.nodes.advancedOptions} defaultOpen={false}>
            <div className="space-y-3">
              <div className="grid gap-3 sm:grid-cols-2">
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
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.nodes.connectionPool}
                  </label>
                  <Input
                    dir="ltr"
                    type="number"
                    min={1}
                    max={64}
                    value={tunConnPool}
                    onChange={(e) => setTunConnPool(e.target.value)}
                  />
                </div>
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
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.nodes.channelSize}
                  </label>
                  <Input
                    dir="ltr"
                    type="number"
                    min={16}
                    max={4096}
                    value={tunChanSize}
                    onChange={(e) => setTunChanSize(e.target.value)}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.nodes.heartbeatSec}
                  </label>
                  <UnitInput
                    dir="ltr"
                    type="number"
                    unit="sec"
                    value={tunHeartbeat}
                    onChange={(e) => setTunHeartbeat(e.target.value)}
                  />
                </div>
              </div>

              {(tunMode === 'ws' || tunMode === 'wss' || tunMode === 'wsmux' || tunMode === 'wssmux') && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.nodes.wsPath}
                  </label>
                  <Input
                    dir="ltr"
                    value={tunWsPath}
                    onChange={(e) => setTunWsPath(e.target.value)}
                    placeholder="/ws/auto"
                  />
                </div>
              )}

              <Switch checked={tunNoDelay} onChange={setTunNoDelay} label={t.nodes.noDelay} />
            </div>
          </Accordion>
        </div>
      </Modal>
    </div>
  );
}
