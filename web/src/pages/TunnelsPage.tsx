import { useEffect, useMemo, useState } from 'react';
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
  DownloadCloud,
  Layers,
  Loader2,
  Network,
  Pencil,
  Plus,
  Radio,
  RotateCw,
  Shield,
  Terminal,
  Trash2,
  Zap,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { copyToClipboard } from '../lib/clipboard';
import { useI18n } from '../i18n/I18nContext';
import { cn, formatBytes } from '../lib/utils';
import type {
  EnrollTokenResponse,
  NodeServer,
  TunnelEngine,
  TunnelItem,
  TunnelMode,
  TunnelPreset,
  TunnelTestResponse,
} from '../types';
import { Badge, Button, Card, Input, Modal, UnitInput } from '../components/ui/Primitives';
import { Select, type SelectOption } from '../components/ui/Select';
import { Accordion, SegmentedControl, Switch, Tabs } from '../components/ui/Controls';

type TunnelsTab = 'tunnels' | 'relays' | 'engines';

const ENGINE_TRANSPORTS: Record<TunnelEngine, { value: TunnelMode; label: string; desc: string }[]> = {
  native: [
    { value: 'tcpmux', label: 'TCP-Mux (Recommended)', desc: 'Reverse TCP + SMUX multiplexing' },
    { value: 'tcp', label: 'TCP Pool', desc: 'Pre-warmed reverse TCP connection pool' },
    { value: 'stealth', label: 'Stealth TLS', desc: 'Encrypted TLS carrier, silent probe drop' },
    { value: 'ws', label: 'WebSocket', desc: 'HTTP WebSocket reverse pool' },
    { value: 'wsmux', label: 'WS-Mux', desc: 'WebSocket + SMUX multiplexing' },
    { value: 'wss', label: 'WSS (TLS)', desc: 'Secure WebSocket over TLS' },
    { value: 'wssmux', label: 'WSS-Mux (TLS)', desc: 'Secure WebSocket + SMUX multiplexing' },
    { value: 'udp', label: 'Raw UDP', desc: 'Minimal-overhead reverse UDP carrier' },
    { value: 'udp_kcp', label: 'KCP + FEC', desc: 'Reed-Solomon FEC over UDP for lossy links' },
    { value: 'udp_quic', label: 'QUIC (Encrypted)', desc: 'Self-tuning encrypted QUIC UDP carrier' },
    { value: 'icmp', label: 'ICMP (Root Linux)', desc: 'ICMP Echo tunnel when TCP/UDP filtered' },
    { value: 'direct', label: 'Direct Forward', desc: 'Stateless Iran to Kharej direct forward' },
  ],
  backhaul: [
    { value: 'tcpmux', label: 'TCP-Mux', desc: 'Backhaul SMUX v2 multiplexed TCP' },
    { value: 'tcp', label: 'TCP', desc: 'Backhaul raw pooled TCP' },
    { value: 'ws', label: 'WS', desc: 'Backhaul WebSocket transport' },
    { value: 'wsmux', label: 'WS-Mux', desc: 'Backhaul WebSocket + SMUX v2' },
    { value: 'wss', label: 'WSS', desc: 'Backhaul TLS WebSocket' },
    { value: 'wssmux', label: 'WSS-Mux', desc: 'Backhaul TLS WebSocket + SMUX v2' },
    { value: 'udp', label: 'UDP', desc: 'Backhaul UDP carrier' },
  ],
  rathole: [
    { value: 'noise', label: 'Noise (Curve25519)', desc: 'Encrypted Noise protocol with auto keypair' },
    { value: 'tcp', label: 'TCP', desc: 'High-speed Rust TCP reverse tunnel' },
    { value: 'tls', label: 'TLS', desc: 'TLS encrypted reverse tunnel' },
    { value: 'websocket', label: 'WebSocket', desc: 'WebSocket reverse transport' },
  ],
  gost: [
    { value: 'relay+mwss', label: 'Relay + MWSS', desc: 'Multiplexed Secure WebSocket relay' },
    { value: 'relay+tcp', label: 'Relay + TCP', desc: 'GOST v3 TCP reverse relay' },
    { value: 'relay+tls', label: 'Relay + TLS', desc: 'GOST v3 TLS reverse relay' },
    { value: 'relay+ws', label: 'Relay + WS', desc: 'GOST v3 WebSocket reverse relay' },
    { value: 'relay+wss', label: 'Relay + WSS', desc: 'GOST v3 Secure WebSocket relay' },
    { value: 'relay+kcp', label: 'Relay + KCP', desc: 'GOST v3 KCP UDP reverse relay' },
    { value: 'relay+quic', label: 'Relay + QUIC', desc: 'GOST v3 QUIC reverse relay' },
    { value: 'relay+grpc', label: 'Relay + gRPC', desc: 'GOST v3 gRPC reverse relay' },
    { value: 'relay+h2', label: 'Relay + HTTP/2', desc: 'GOST v3 HTTP/2 reverse relay' },
    { value: 'direct', label: 'Direct Forward', desc: 'GOST v3 direct TCP/UDP forwarder' },
  ],
};

function randomPort(): number {
  return Math.floor(Math.random() * 40000) + 12000;
}

function isUdpInboundProtocol(proto: string): boolean {
  return ['wireguard', 'amneziawg', 'hysteria2'].includes(proto);
}

function engineBadgeTone(engine: string): 'sky' | 'emerald' | 'amber' | 'indigo' {
  switch (engine) {
    case 'backhaul':
      return 'amber';
    case 'rathole':
      return 'emerald';
    case 'gost':
      return 'indigo';
    default:
      return 'sky';
  }
}

function engineDisplayName(engine: string): string {
  switch (engine) {
    case 'backhaul':
      return 'Backhaul';
    case 'rathole':
      return 'Rathole';
    case 'gost':
      return 'GOST v3';
    default:
      return 'Native';
  }
}

function requiredPortsForTunnel(tun: TunnelItem): string[] {
  const out: string[] = [];
  const udpCarrier = ['udp', 'udp_kcp', 'udp_quic', 'relay+kcp', 'relay+quic'].includes(tun.mode);
  if (tun.transport_port > 0 && tun.mode !== 'direct' && tun.mode !== 'icmp') {
    out.push(`${tun.transport_port}/${udpCarrier ? 'UDP' : 'TCP'} (Carrier)`);
  }
  const carryTcp = tun.config?.carry_tcp ?? tun.protocol !== 'udp';
  const carryUdp = tun.config?.carry_udp ?? tun.protocol !== 'tcp';
  if (tun.listen_port > 0) {
    const label = carryTcp && carryUdp ? 'TCP+UDP' : carryUdp ? 'UDP' : 'TCP';
    out.push(`${tun.listen_port}/${label} (Forward)`);
  }
  return out;
}

export function TunnelsPage() {
  const { lang, t } = useI18n();
  const isFa = lang === 'fa';
  const queryClient = useQueryClient();

  const [tab, setTab] = useState<TunnelsTab>('tunnels');
  const [engineFilter, setEngineFilter] = useState<string>('all');
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const [tunnelModalOpen, setTunnelModalOpen] = useState(false);
  const [editingTunnel, setEditingTunnel] = useState<TunnelItem | null>(null);
  const [tunName, setTunName] = useState('');
  const [tunEngine, setTunEngine] = useState<TunnelEngine>('native');
  const [tunMode, setTunMode] = useState<TunnelMode>('tcpmux');
  const [tunIranId, setTunIranId] = useState('');
  const [tunForeignId, setTunForeignId] = useState('');
  const [tunInboundId, setTunInboundId] = useState('');
  const [tunPreset, setTunPreset] = useState<TunnelPreset>('balanced');
  const [tunCarryTcp, setTunCarryTcp] = useState(true);
  const [tunCarryUdp, setTunCarryUdp] = useState(false);
  const [tunListenPort, setTunListenPort] = useState('26704');
  const [tunTargetPort, setTunTargetPort] = useState('443');
  const [tunTransportPort, setTunTransportPort] = useState('0');
  const [tunLimitGB, setTunLimitGB] = useState('0');
  const [tunFallback, setTunFallback] = useState('');
  const [tunSni, setTunSni] = useState('');
  const [tunMtu, setTunMtu] = useState('1280');
  const [tunHeartbeat, setTunHeartbeat] = useState('20');
  const [tunMuxConns, setTunMuxConns] = useState('2');
  const [tunConnPool, setTunConnPool] = useState('4');
  const [tunChanSize, setTunChanSize] = useState('256');
  const [tunNoDelay, setTunNoDelay] = useState(true);
  const [tunWsPath, setTunWsPath] = useState('');
  const [tunAutoHost, setTunAutoHost] = useState(true);
  const [tunSendProxyProto, setTunSendProxyProto] = useState(false);
  const [tunProxyProtoVersion, setTunProxyProtoVersion] = useState('2');
  const [tunSyncInboundProxy, setTunSyncInboundProxy] = useState(true);
  const [tunError, setTunError] = useState('');

  const [testingId, setTestingId] = useState<number | null>(null);
  const [testResults, setTestResults] = useState<Record<number, TunnelTestResponse>>({});

  const [relayModalOpen, setRelayModalOpen] = useState(false);
  const [relayName, setRelayName] = useState('');
  const [enrollData, setEnrollData] = useState<EnrollTokenResponse | null>(null);
  const [remainingSec, setRemainingSec] = useState(0);
  const [enrollErr, setEnrollErr] = useState('');
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [expandedErrRelay, setExpandedErrRelay] = useState<number | null>(null);

  const [installingKey, setInstallingKey] = useState('');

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

  const inboundsQuery = useQuery({
    queryKey: ['inbounds'],
    queryFn: () => api.listInbounds(),
    enabled: tunnelModalOpen,
  });

  const allNodes = nodesQuery.data?.nodes ?? [];
  const masterVersion = nodesQuery.data?.master_version ?? '';
  const vpnNodes = useMemo(
    () => allNodes.filter((n) => n.node_role !== 'mixel'),
    [allNodes],
  );
  const mixelRelays = useMemo(
    () => allNodes.filter((n) => n.node_role === 'mixel'),
    [allNodes],
  );
  const tunnels = tunnelsQuery.data?.tunnels ?? [];
  const filteredTunnels = useMemo(
    () =>
      engineFilter === 'all'
        ? tunnels
        : tunnels.filter((item) => (item.engine || 'native') === engineFilter),
    [tunnels, engineFilter],
  );

  useEffect(() => {
    if (!enrollData?.expires_at) {
      setRemainingSec(0);
      return;
    }
    const tick = () => {
      const diff = Math.max(0, Math.floor((new Date(enrollData.expires_at).getTime() - Date.now()) / 1000));
      setRemainingSec(diff);
    };
    tick();
    const timer = window.setInterval(tick, 1000);
    return () => window.clearInterval(timer);
  }, [enrollData]);

  const createRelayTokenMutation = useMutation({
    mutationFn: api.createEnrollToken,
    onSuccess: (res) => {
      setEnrollData(res);
      setEnrollErr('');
    },
    onError: (err) => setEnrollErr(err instanceof ApiError ? err.message : 'Failed to generate token'),
  });

  const saveTunnelMutation = useMutation({
    mutationFn: async () => {
      const limitBytes = Math.max(0, Math.round((Number(tunLimitGB) || 0) * 1024 * 1024 * 1024));
      const payload = {
        name: tunName.trim(),
        iran_node_id: Number(tunIranId),
        foreign_node_id: Number(tunForeignId),
        inbound_id: tunInboundId ? Number(tunInboundId) : null,
        engine: tunEngine,
        mode: tunMode,
        carry_tcp: tunCarryTcp,
        carry_udp: tunCarryUdp,
        preset: tunPreset,
        listen_port: Number(tunListenPort) || 0,
        target_port: Number(tunTargetPort) || 0,
        transport_port: Number(tunTransportPort) || 0,
        mtu: Number(tunMtu) || 1280,
        heartbeat_sec: Number(tunHeartbeat) || 20,
        mux_conns: Number(tunMuxConns) || 2,
        connection_pool: Number(tunConnPool) || 4,
        channel_size: Number(tunChanSize) || 256,
        nodelay: tunNoDelay,
        ws_path: tunWsPath.trim(),
        traffic_limit_bytes: limitBytes,
        fallback_mode: tunEngine === 'native' ? tunFallback : '',
        sni: tunSni.trim(),
        send_proxy_protocol: tunSendProxyProto,
        proxy_protocol_version: Number(tunProxyProtoVersion) === 1 ? 1 : 2,
        sync_inbound_proxy_protocol: tunSendProxyProto && tunSyncInboundProxy,
        auto_create_host: tunAutoHost,
      };
      if (editingTunnel) {
        return api.updateTunnel(editingTunnel.id, payload);
      }
      return api.createTunnel(payload);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['tunnels'] });
      queryClient.invalidateQueries({ queryKey: ['hosts'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
      setTunnelModalOpen(false);
      setTunError('');
      setFeedback({
        type: 'ok',
        text: isFa ? 'تانل ذخیره شد و همگام‌سازی دوطرفه انجام شد.' : 'Tunnel saved and synced to both Iran relay and Kharej node.',
      });
    },
    onError: (err) => setTunError(err instanceof ApiError ? err.message : 'Failed to save tunnel'),
  });

  const toggleTunnelMutation = useMutation({
    mutationFn: api.toggleTunnel,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['tunnels'] });
      queryClient.invalidateQueries({ queryKey: ['hosts'] });
    },
  });

  const deleteTunnelMutation = useMutation({
    mutationFn: api.deleteTunnel,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['tunnels'] });
      queryClient.invalidateQueries({ queryKey: ['hosts'] });
    },
  });

  const deleteRelayMutation = useMutation({
    mutationFn: api.deleteNode,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
      queryClient.invalidateQueries({ queryKey: ['tunnels'] });
    },
  });

  const updateRelayMutation = useMutation({
    mutationFn: (id: number) => api.updateNode(id, true),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
      setFeedback({ type: 'ok', text: isFa ? 'دستور بروزرسانی ارسال شد.' : 'Agent update dispatched.' });
    },
    onError: (err) => setFeedback({ type: 'err', text: err instanceof ApiError ? err.message : 'Update failed' }),
  });

  const restartRelayMutation = useMutation({
    mutationFn: ({ id, engine = 'tunnels' }: { id: number; engine?: string }) => api.restartNodeEngine(id, engine),
    onSuccess: () => {
      setFeedback({ type: 'ok', text: isFa ? 'دستور راه‌اندازی مجدد ارسال شد.' : 'Restart command dispatched to Iran relay.' });
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
    },
    onError: (err) => setFeedback({ type: 'err', text: err instanceof ApiError ? err.message : 'Restart failed' }),
  });

  const openCreateTunnel = () => {
    setEditingTunnel(null);
    setTunName('');
    setTunEngine('native');
    setTunMode('tcpmux');
    setTunIranId(mixelRelays[0] ? String(mixelRelays[0].id) : '');
    setTunForeignId(vpnNodes[0] ? String(vpnNodes[0].id) : '');
    setTunInboundId('');
    setTunPreset('balanced');
    setTunCarryTcp(true);
    setTunCarryUdp(false);
    setTunListenPort(String(randomPort()));
    setTunTargetPort('443');
    setTunTransportPort('0');
    setTunLimitGB('0');
    setTunFallback('');
    setTunSni('');
    setTunMtu('1280');
    setTunHeartbeat('20');
    setTunMuxConns('2');
    setTunConnPool('4');
    setTunChanSize('256');
    setTunNoDelay(true);
    setTunWsPath('');
    setTunAutoHost(true);
    setTunSendProxyProto(false);
    setTunProxyProtoVersion('2');
    setTunSyncInboundProxy(true);
    setTunError('');
    setTunnelModalOpen(true);
  };

  const openEditTunnel = (tun: TunnelItem) => {
    setEditingTunnel(tun);
    setTunName(tun.name);
    const eng = (tun.engine || 'native') as TunnelEngine;
    setTunEngine(eng);
    setTunMode(tun.mode);
    setTunIranId(String(tun.iran_node_id));
    setTunForeignId(String(tun.foreign_node_id));
    setTunInboundId(tun.inbound_id ? String(tun.inbound_id) : '');
    setTunPreset((tun.config?.preset as TunnelPreset) || 'balanced');
    setTunCarryTcp(tun.config?.carry_tcp ?? tun.protocol !== 'udp');
    setTunCarryUdp(tun.config?.carry_udp ?? tun.protocol !== 'tcp');
    setTunListenPort(String(tun.listen_port));
    setTunTargetPort(String(tun.target_port));
    setTunTransportPort(String(tun.transport_port || 0));
    setTunLimitGB(
      tun.traffic_limit_bytes && tun.traffic_limit_bytes > 0
        ? String(Math.round((tun.traffic_limit_bytes / (1024 * 1024 * 1024)) * 100) / 100)
        : '0',
    );
    setTunFallback(tun.config?.fallback_mode || '');
    setTunSni(tun.config?.sni || '');
    setTunMtu(String(tun.mtu || 1280));
    setTunHeartbeat(String(tun.config?.heartbeat_sec || tun.keepalive_sec || 20));
    setTunMuxConns(String(tun.config?.mux_conns || 2));
    setTunConnPool(String(tun.config?.connection_pool || 4));
    setTunChanSize(String(tun.config?.channel_size || 256));
    setTunNoDelay(tun.config?.nodelay ?? true);
    setTunWsPath(tun.config?.ws_path || '');
    setTunAutoHost(Boolean(tun.config?.auto_host_id));
    setTunSendProxyProto(Boolean(tun.send_proxy_protocol));
    setTunProxyProtoVersion(tun.proxy_protocol_version === 1 ? '1' : '2');
    setTunSyncInboundProxy(true);
    setTunError('');
    setTunnelModalOpen(true);
  };

  const handleEngineChange = (nextEng: TunnelEngine) => {
    setTunEngine(nextEng);
    const modes = ENGINE_TRANSPORTS[nextEng];
    if (modes.length > 0 && !modes.some((m) => m.value === tunMode)) {
      setTunMode(modes[0].value);
    }
  };

  const handleTestTunnel = async (id: number) => {
    setTestingId(id);
    try {
      const res = await api.testTunnel(id);
      setTestResults((prev) => ({ ...prev, [id]: res }));
      queryClient.invalidateQueries({ queryKey: ['tunnels'] });
    } catch (err) {
      setTestResults((prev) => ({
        ...prev,
        [id]: {
          reachable: false,
          target_port_open: false,
          latency_ms: 0,
          jitter_ms: 0,
          packet_loss: 100,
          error: err instanceof ApiError ? err.message : 'Test failed',
        },
      }));
    } finally {
      setTestingId(null);
    }
  };

  const handleInstallEngine = async (nodeId: number, eng: 'backhaul' | 'rathole' | 'gost') => {
    const key = `${nodeId}:${eng}`;
    setInstallingKey(key);
    setFeedback(null);
    try {
      const res = await api.installNodeEngine(nodeId, eng, 'latest');
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
      setFeedback({
        type: 'ok',
        text: `${engineDisplayName(eng)} ${res.version || ''} ${isFa ? 'با موفقیت نصب شد.' : 'installed successfully.'}`,
      });
    } catch (err) {
      setFeedback({
        type: 'err',
        text: err instanceof ApiError ? err.message : `Failed to install ${eng}`,
      });
    } finally {
      setInstallingKey('');
    }
  };

  const availableInbounds = useMemo(() => {
    const list = inboundsQuery.data?.inbounds ?? [];
    if (!tunForeignId) return list;
    return list.filter((i) => String(i.node_id) === tunForeignId);
  }, [inboundsQuery.data, tunForeignId]);

  const iranOptions: SelectOption[] = mixelRelays.map((n) => ({
    value: String(n.id),
    label: `${n.name} (${n.host})`,
    description: n.status === 'online' ? t.online : t.offline,
  }));

  const foreignOptions: SelectOption[] = vpnNodes.map((n) => ({
    value: String(n.id),
    label: `${n.name} (${n.host})`,
    description: n.status === 'online' ? t.online : t.offline,
  }));

  const inboundOptions: SelectOption[] = [
    { value: '', label: isFa ? 'پورت دستی (بدون اینباند متصل)' : 'Manual Target Port (Unlinked)' },
    ...availableInbounds.map((i) => ({
      value: String(i.id),
      label: `${i.tag} · ${i.protocol.toUpperCase()} :${i.listen_port}`,
    })),
  ];

  const transportOptions: SelectOption[] = ENGINE_TRANSPORTS[tunEngine].map((m) => ({
    value: m.value,
    label: m.label,
    description: m.desc,
  }));

  const fallbackOptions: SelectOption[] = [
    { value: '', label: isFa ? 'بدون پشتیبان خودکار' : 'Disabled' },
    { value: 'tcpmux', label: 'TCP-Mux' },
    { value: 'tcp', label: 'TCP Pool' },
    { value: 'wssmux', label: 'WSS-Mux (TLS)' },
    { value: 'stealth', label: 'Stealth TLS' },
  ];

  const onlineRelaysCount = mixelRelays.filter((n) => n.status === 'online').length;
  const upTunnelsCount = tunnels.filter((tun) => tun.status === 'up').length;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Tabs value={tab} onChange={setTab} tabs={[
            { id: 'tunnels', label: `${isFa ? 'تانل‌ها' : 'Tunnels'} (${upTunnelsCount}/${tunnels.length})` },
            { id: 'relays', label: `${isFa ? 'سرورهای ایران (mixel)' : 'Iran Relays (mixel)'} (${onlineRelaysCount}/${mixelRelays.length})` },
            { id: 'engines', label: isFa ? 'موتورهای تانل' : 'Tunnel Engines' },
          ]} />

        <div className="flex flex-wrap items-center gap-2">
          {tab === 'tunnels' && (
            <Button onClick={openCreateTunnel}>
              <Plus className="h-4 w-4" />
              {isFa ? 'ساخت تانل جدید' : 'New Tunnel'}
            </Button>
          )}
          {tab === 'relays' && (
            <Button
              onClick={() => {
                setRelayName('');
                setEnrollData(null);
                setEnrollErr('');
                setRelayModalOpen(true);
              }}
            >
              <Plus className="h-4 w-4" />
              {isFa ? 'افزودن سرور ایران (mixel)' : 'Add Iran Relay'}
            </Button>
          )}
        </div>
      </div>

      {feedback && (
        <div
          className={cn(
            'flex items-center justify-between rounded-xl border px-4 py-2.5 text-xs font-medium',
            feedback.type === 'ok'
              ? 'border-[#30d158]/30 bg-[#30d158]/10 text-[#1e8e3e] dark:text-[#30d158]'
              : 'border-[#ff453a]/30 bg-[#ff453a]/10 text-[#ff453a]',
          )}
        >
          <span>{feedback.text}</span>
          <button type="button" onClick={() => setFeedback(null)} className="opacity-70 hover:opacity-100">
            ×
          </button>
        </div>
      )}

      {tab === 'tunnels' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            {(['all', 'native', 'backhaul', 'rathole', 'gost'] as const).map((eng) => (
              <button
                key={eng}
                type="button"
                onClick={() => setEngineFilter(eng)}
                className={cn(
                  'rounded-md border px-3 py-1 text-xs font-medium transition-all duration-200 ease-apple',
                  engineFilter === eng
                    ? 'border-accent bg-accent text-accentFg'
                    : 'border-hairline bg-subtle text-inkSecondary hover:text-ink',
                )}
              >
                {eng === 'all' ? (isFa ? 'همه موتورها' : 'All Engines') : engineDisplayName(eng)}
              </button>
            ))}
          </div>

          {filteredTunnels.length === 0 ? (
            <Card className="p-10 text-center">
              <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-xl bg-accent/12 text-accent">
                <Network className="h-5 w-5" />
              </div>
              <div className="text-sm font-semibold text-ink">
                {isFa ? 'هیچ تانلی تعریف نشده است' : 'No Tunnels Configured'}
              </div>
              <p className="mx-auto mt-1 max-w-md text-xs text-inkMuted">
                {isFa
                  ? 'یک سرور ایران (mixel) و یک سرور خارج (node_mix) را با موتورهای Native، Backhaul، Rathole یا GOST v3 متصل کنید.'
                  : 'Connect an Iran Relay (mixel) to a Kharej VPN Node (node_mix) using Native, Backhaul, Rathole, or GOST v3.'}
              </p>
              <div className="mt-4">
                <Button onClick={openCreateTunnel}>
                  <Plus className="h-4 w-4" />
                  {isFa ? 'ساخت اولین تانل' : 'Create First Tunnel'}
                </Button>
              </div>
            </Card>
          ) : (
            <div className="space-y-3">
              {filteredTunnels.map((tun) => {
                const eng = tun.engine || 'native';
                const statusTone =
                  tun.status === 'up'
                    ? 'emerald'
                    : tun.status === 'degraded'
                      ? 'amber'
                      : tun.status === 'down'
                        ? 'rose'
                        : 'neutral';
                const reqPorts = testResults[tun.id]?.required_ports ?? requiredPortsForTunnel(tun);
                const liveTest = testResults[tun.id];
                const totalBytes = (tun.rx_bytes || 0) + (tun.tx_bytes || 0);
                const limitBytes = tun.traffic_limit_bytes || 0;
                const limitPct = limitBytes > 0 ? Math.min(100, Math.round((totalBytes / limitBytes) * 100)) : 0;
                const hasProxyProto = Boolean(
                  tun.send_proxy_protocol || (tun.config as { send_proxy_protocol?: boolean } | undefined)?.send_proxy_protocol,
                );
                const hasActualFailure =
                  tun.enabled &&
                  (tun.status === 'down' || tun.status === 'degraded') &&
                  Boolean(tun.iran_error || tun.foreign_error || tun.last_error);

                return (
                  <Card key={tun.id} className="p-4 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex min-w-0 flex-wrap items-center gap-2">
                        <span className="truncate text-sm font-semibold text-ink">{tun.name}</span>
                        <Badge tone={statusTone} dot>
                          {tun.status.toUpperCase()}
                        </Badge>
                        {reqPorts.map((p) => (
                          <span
                            key={p}
                            dir="ltr"
                            title={isFa ? 'پورت فایروال ایران' : 'Iran firewall port'}
                            className="rounded-md border border-hairline bg-subtle px-1.5 py-0.5 font-mono text-[10px] text-inkMuted"
                          >
                            {p}
                          </span>
                        ))}
                      </div>

                      <div className="flex items-center gap-1.5">
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={testingId === tun.id}
                          onClick={() => handleTestTunnel(tun.id)}
                        >
                          {testingId === tun.id ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" />
                          ) : (
                            <Zap className="h-3.5 w-3.5" />
                          )}
                          {isFa ? 'تست لینک' : 'Test Link'}
                        </Button>
                        <Switch
                          checked={tun.enabled}
                          onChange={() => toggleTunnelMutation.mutate(tun.id)}
                        />
                        <Button
                          size="sm"
                          variant="ghost"
                          className="h-8 w-8 p-0"
                          title={t.edit}
                          onClick={() => openEditTunnel(tun)}
                        >
                          <Pencil className="h-3.5 w-3.5" />
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          className="h-8 w-8 p-0 hover:bg-bad/10 hover:text-bad"
                          title={t.delete}
                          onClick={() => {
                            if (window.confirm(t.confirmDelete)) {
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
                      className="grid gap-2 rounded-lg border border-hairline bg-inset p-3 text-xs lg:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)] lg:items-center"
                    >
                      <div className="min-w-0">
                        <div className="text-[10px] font-medium uppercase tracking-wider text-inkMuted">
                          Iran Entry · {tun.iran_node_name || 'mixel'}
                        </div>
                        <div className="mt-0.5 truncate font-mono font-semibold text-ink">
                          {tun.iran_node_host || tun.iran_node_name}:{tun.listen_port}
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5 border-y border-hairline py-2 lg:border-y-0 lg:px-3 lg:py-0">
                        <ArrowRight className="hidden h-3.5 w-3.5 text-inkMuted lg:inline" />
                        <Badge tone={engineBadgeTone(eng)}>{engineDisplayName(eng)}</Badge>
                        <Badge tone="neutral" className="font-mono">
                          {tun.mode.toUpperCase()}
                        </Badge>
                        {hasProxyProto && (
                          <Badge tone="emerald" className="font-mono">
                            PROXY v{tun.proxy_protocol_version || 2}
                          </Badge>
                        )}
                        <Badge tone="neutral" className="font-mono">
                          {tun.latency_ms > 0 ? `${tun.latency_ms.toFixed(1)} ms` : '— ms'}
                        </Badge>
                        <Badge tone="neutral" className="font-mono">
                          {formatBytes(totalBytes)}
                        </Badge>
                        <ArrowRight className="hidden h-3.5 w-3.5 text-inkMuted lg:inline" />
                      </div>

                      <div className="min-w-0 lg:text-end">
                        <div className="text-[10px] font-medium uppercase tracking-wider text-inkMuted">
                          Kharej Exit · {tun.foreign_node_name || 'node_mix'}
                        </div>
                        <div className="mt-0.5 truncate font-mono font-semibold text-ink">
                          {tun.foreign_node_host || tun.foreign_node_name}:{tun.target_port}
                        </div>
                      </div>
                    </div>

                    {limitBytes > 0 && (
                      <div>
                        <div className="mb-1 flex justify-between text-[11px] text-inkMuted">
                          <span>{isFa ? 'محدودیت حجم تانل' : 'Tunnel Traffic Cap'}</span>
                          <span dir="ltr" className="font-mono">
                            {formatBytes(totalBytes)} / {formatBytes(limitBytes)} ({limitPct}%)
                          </span>
                        </div>
                        <div className="h-1 overflow-hidden rounded-full bg-hairline">
                          <div
                            className={cn(
                              'h-full rounded-full transition-all',
                              limitPct >= 90 ? 'bg-bad' : 'bg-accent',
                            )}
                            style={{ width: `${limitPct}%` }}
                          />
                        </div>
                      </div>
                    )}

                    {hasActualFailure && (
                      <div className="space-y-1 rounded-lg border border-bad/30 bg-bad/10 px-3 py-2 text-[11px] text-bad">
                        {tun.iran_error && (
                          <div dir="ltr" className="font-mono">
                            Iran (mixel): {tun.iran_error}
                          </div>
                        )}
                        {tun.foreign_error && (
                          <div dir="ltr" className="font-mono">
                            Kharej (node_mix): {tun.foreign_error}
                          </div>
                        )}
                        {!tun.iran_error && !tun.foreign_error && tun.last_error && (
                          <div dir="ltr" className="font-mono">
                            {tun.last_error}
                          </div>
                        )}
                      </div>
                    )}

                    {liveTest && (
                      <div
                        className={cn(
                          'rounded-lg border px-3 py-2 text-xs',
                          liveTest.reachable && liveTest.target_port_open
                            ? 'border-ok/30 bg-ok/10 text-[#15803d] dark:text-[#4ade80]'
                            : 'border-bad/30 bg-bad/10 text-bad',
                        )}
                      >
                        {liveTest.detail || liveTest.error}
                      </div>
                    )}
                  </Card>
                );
              })}
            </div>
          )}
        </div>
      )}

      {tab === 'relays' && (
        <div className="space-y-4">
          {mixelRelays.length === 0 ? (
            <Card className="p-10 text-center">
              <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-xl bg-accent/12 text-accent">
                <Radio className="h-5 w-5" />
              </div>
              <div className="text-sm font-semibold text-ink">
                {isFa ? 'هیچ سرور ایران (mixel) متصل نشده است' : 'No Iran Relays Connected'}
              </div>
              <p className="mx-auto mt-1 max-w-md text-xs text-inkMuted">
                {isFa
                  ? 'سرور ایران (mixel) را با دستور نصب تک‌خطی mTLS متصل کنید تا تانل‌ها را مدیریت کنید.'
                  : 'Enroll an Iran entry relay (mixel) with a one-line zero-shell mTLS bootstrap command.'}
              </p>
              <div className="mt-4">
                <Button
                  onClick={() => {
                    setRelayName('');
                    setEnrollData(null);
                    setEnrollErr('');
                    setRelayModalOpen(true);
                  }}
                >
                  <Plus className="h-4 w-4" />
                  {isFa ? 'افزودن سرور ایران' : 'Add Iran Relay'}
                </Button>
              </div>
            </Card>
          ) : (
            <div className="grid gap-4 md:grid-cols-2">
              {mixelRelays.map((relay: NodeServer) => {
                const isOnline = relay.status === 'online';
                const outdated =
                  Boolean(masterVersion) &&
                  Boolean(relay.agent_version) &&
                  relay.agent_version !== masterVersion;
                const showErrs = expandedErrRelay === relay.id;

                return (
                  <Card key={relay.id} className="p-5 space-y-4">
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="truncate text-[15px] font-semibold text-ink">{relay.name}</span>
                          <Badge tone={isOnline ? 'emerald' : 'rose'}>
                            {isOnline ? t.online : t.offline}
                          </Badge>
                          <Badge tone="sky">mixel</Badge>
                          {relay.agent_version && (
                            <Badge tone={outdated ? 'amber' : 'neutral'}>{relay.agent_version}</Badge>
                          )}
                        </div>
                        <div dir="ltr" className="mt-1 font-mono text-xs text-inkMuted">
                          {relay.host}
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        <Button
                          size="sm"
                          variant={outdated ? 'primary' : 'secondary'}
                          onClick={() => updateRelayMutation.mutate(relay.id)}
                          disabled={!isOnline || updateRelayMutation.isPending}
                        >
                          <DownloadCloud className="h-3.5 w-3.5" />
                          {isFa ? 'بروزرسانی' : 'Update'}
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => restartRelayMutation.mutate({ id: relay.id, engine: 'tunnels' })}
                          disabled={!isOnline || restartRelayMutation.isPending}
                          title={isFa ? 'ریستارت موتورهای تانل' : 'Restart Tunnel Engines'}
                        >
                          <RotateCw className="h-3.5 w-3.5" />
                          {isFa ? 'ریستارت' : 'Restart'}
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => {
                            if (window.confirm(isFa ? 'سرویس ایجنت mixel ریستارت شود؟' : 'Restart mixel agent process on this Iran relay?')) {
                              restartRelayMutation.mutate({ id: relay.id, engine: 'agent' });
                            }
                          }}
                          disabled={!isOnline || restartRelayMutation.isPending}
                          title={isFa ? 'ریستارت ایجنت' : 'Restart Agent'}
                        >
                          {isFa ? 'ریستارت ایجنت' : 'Restart Agent'}
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => {
                            if (window.confirm(t.confirmDelete)) {
                              deleteRelayMutation.mutate(relay.id);
                            }
                          }}
                        >
                          <Trash2 className="h-3.5 w-3.5 text-[#ff453a]" />
                        </Button>
                      </div>
                    </div>

                    <div className="grid grid-cols-3 gap-2.5">
                      <div className="rounded-lg border border-hairline bg-subtle/70 px-3 py-2">
                        <div className="text-[10px] text-inkMuted">CPU</div>
                        <div dir="ltr" className="font-mono text-xs font-semibold text-ink">
                          {Math.round(relay.cpu_usage)}%
                        </div>
                      </div>
                      <div className="rounded-lg border border-hairline bg-subtle/70 px-3 py-2">
                        <div className="text-[10px] text-inkMuted">RAM</div>
                        <div dir="ltr" className="font-mono text-xs font-semibold text-ink">
                          {Math.round(relay.ram_usage)}%
                        </div>
                      </div>
                      <div className="rounded-lg border border-hairline bg-subtle/70 px-3 py-2">
                        <div className="text-[10px] text-inkMuted">{isFa ? 'تانل فعال' : 'Tunnels'}</div>
                        <div dir="ltr" className="font-mono text-xs font-semibold text-ink">
                          {relay.active_tunnels}
                        </div>
                      </div>
                    </div>

                    {relay.error_logs && relay.error_logs.length > 0 && (
                      <div>
                        <button
                          type="button"
                          onClick={() => setExpandedErrRelay(showErrs ? null : relay.id)}
                          className="inline-flex items-center gap-1 text-xs font-medium text-[#ff9f0a]"
                        >
                          <AlertTriangle className="h-3.5 w-3.5" />
                          <span>
                            {isFa ? `گزارش خطا (${relay.error_logs.length})` : `Error Logs (${relay.error_logs.length})`}
                          </span>
                          {showErrs ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                        </button>
                        {showErrs && (
                          <div dir="ltr" className="mt-2 max-h-36 overflow-y-auto rounded-lg border border-hairline bg-panel p-2.5 font-mono text-[11px] text-inkSecondary">
                            {relay.error_logs.map((line, i) => (
                              <div key={i}>{line}</div>
                            ))}
                          </div>
                        )}
                      </div>
                    )}
                  </Card>
                );
              })}
            </div>
          )}
        </div>
      )}

      {tab === 'engines' && (
        <div className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {[
              {
                key: 'native',
                name: 'MixGate Native',
                tone: 'sky' as const,
                desc: isFa
                  ? 'موتور داخلی Pure-Go با ۱۲ ترنسپورت از جمله TCP-Mux، QUIC، KCP، Stealth و ICMP'
                  : 'Built-in Pure-Go engine with 12 transports: TCP-Mux, QUIC, KCP, Stealth, WSS-Mux, ICMP',
              },
              {
                key: 'backhaul',
                name: 'Backhaul',
                tone: 'amber' as const,
                desc: isFa
                  ? 'باینری رسمی Musixal/Backhaul با SMUX v2، استخر اتصال تهاجمی و آمار زنده'
                  : 'Official Musixal/Backhaul binary with SMUX v2, aggressive pool, and live stats',
              },
              {
                key: 'rathole',
                name: 'Rathole',
                tone: 'emerald' as const,
                desc: isFa
                  ? 'باینری رسمی Rust با رمزنگاری Curve25519 Noise و مصرف رم بسیار پایین'
                  : 'Official Rust binary with Curve25519 Noise encryption and minimal memory footprint',
              },
              {
                key: 'gost',
                name: 'GOST v3',
                tone: 'indigo' as const,
                desc: isFa
                  ? 'باینری رسمی go-gost v3 با پشتیبانی از MWSS، gRPC، HTTP/2، QUIC و متریک Prometheus'
                  : 'Official go-gost v3 supporting MWSS, gRPC, HTTP/2, QUIC, and Prometheus metrics',
              },
            ].map((item) => (
              <Card key={item.key} className="p-4 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-ink">{item.name}</span>
                  <Badge tone={item.tone}>{item.key === 'native' ? 'Built-in' : 'Official'}</Badge>
                </div>
                <p className="text-xs leading-relaxed text-inkMuted">{item.desc}</p>
              </Card>
            ))}
          </div>

          <Card className="overflow-hidden">
            <div className="border-b border-hairline px-5 py-3.5 flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold text-ink">
                <Layers className="h-4 w-4 text-accent" />
                {isFa ? 'ماتریس نصب موتورهای تانل روی سرورها' : 'Engine Installation Matrix'}
              </div>
              <Badge tone="neutral">{allNodes.length} {isFa ? 'سرور' : 'Servers'}</Badge>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-start text-xs">
                <thead className="border-b border-hairline text-inkMuted">
                  <tr>
                    <th className="px-5 py-3 text-start font-medium">{isFa ? 'سرور' : 'Server'}</th>
                    <th className="px-4 py-3 text-start font-medium">Native</th>
                    <th className="px-4 py-3 text-start font-medium">Backhaul</th>
                    <th className="px-4 py-3 text-start font-medium">Rathole</th>
                    <th className="px-4 py-3 text-start font-medium">GOST v3</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-hairline">
                  {allNodes.map((n) => {
                    const engines = n.engine_status?.tunnel_engines ?? {};
                    const isOnline = n.status === 'online';
                    return (
                      <tr key={n.id} className="transition-colors hover:bg-subtle/60">
                        <td className="px-5 py-3.5">
                          <div className="flex items-center gap-2">
                            <span
                              className={cn(
                                'h-2 w-2 rounded-full',
                                isOnline ? 'bg-[#30d158]' : 'bg-[#ff453a]',
                              )}
                            />
                            <span className="font-semibold text-ink">{n.name}</span>
                            <Badge tone={n.node_role === 'mixel' ? 'sky' : 'neutral'}>
                              {n.node_role === 'mixel' ? 'Iran Relay' : 'VPN Node'}
                            </Badge>
                          </div>
                          <div dir="ltr" className="mt-0.5 ps-4 font-mono text-[11px] text-inkMuted">
                            {n.host}
                          </div>
                        </td>
                        <td className="px-4 py-3.5">
                          <Badge tone="emerald">
                            <Check className="h-3 w-3" />
                            {engines.native?.version || n.agent_version || 'v0.4.0'}
                          </Badge>
                        </td>
                        {(['backhaul', 'rathole', 'gost'] as const).map((eng) => {
                          const info = engines[eng];
                          const busy = installingKey === `${n.id}:${eng}`;
                          return (
                            <td key={eng} className="px-4 py-3.5">
                              <div className="flex items-center gap-2">
                                {info?.installed ? (
                                  <Badge tone="emerald">{info.version || 'Installed'}</Badge>
                                ) : (
                                  <Badge tone="neutral">{isFa ? 'نصب نشده' : 'Not Installed'}</Badge>
                                )}
                                <Button
                                  size="sm"
                                  variant="secondary"
                                  disabled={!isOnline || busy}
                                  onClick={() => handleInstallEngine(n.id, eng)}
                                >
                                  {busy ? (
                                    <Loader2 className="h-3 w-3 animate-spin" />
                                  ) : (
                                    <DownloadCloud className="h-3 w-3" />
                                  )}
                                  {info?.installed
                                    ? isFa
                                      ? 'بروزرسانی'
                                      : 'Update'
                                    : isFa
                                      ? 'نصب'
                                      : 'Install'}
                                </Button>
                              </div>
                            </td>
                          );
                        })}
                      </tr>
                    );
                  })}
                  {allNodes.length === 0 && (
                    <tr>
                      <td colSpan={5} className="px-5 py-8 text-center text-inkMuted">
                        {t.noData}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </Card>
        </div>
      )}

      <Modal
        open={tunnelModalOpen}
        onClose={() => setTunnelModalOpen(false)}
        title={editingTunnel ? (isFa ? 'ویرایش تانل' : 'Edit Tunnel') : isFa ? 'ساخت تانل جدید' : 'Create Tunnel'}
        size="lg"
        footer={
          <>
            <Button variant="secondary" onClick={() => setTunnelModalOpen(false)}>
              {t.cancel}
            </Button>
            <Button
              disabled={saveTunnelMutation.isPending || !tunName.trim() || !tunIranId || !tunForeignId}
              onClick={() => saveTunnelMutation.mutate()}
            >
              {saveTunnelMutation.isPending && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              {editingTunnel ? t.saveChanges : t.create}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
              {isFa ? 'انتخاب موتور تانل' : 'Tunnel Engine'}
            </label>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              {(['native', 'backhaul', 'rathole', 'gost'] as TunnelEngine[]).map((eng) => (
                <button
                  key={eng}
                  type="button"
                  onClick={() => handleEngineChange(eng)}
                  className={cn(
                    'rounded-xl border px-3 py-2.5 text-start transition-all duration-200 ease-apple',
                    tunEngine === eng
                      ? 'border-accent bg-accent/14 text-accent'
                      : 'border-hairline bg-subtle text-inkSecondary hover:border-hairlineHover hover:text-ink',
                  )}
                >
                  <div className="text-xs font-semibold">{engineDisplayName(eng)}</div>
                  <div className="mt-0.5 text-[10px] opacity-75">
                    {eng === 'native'
                      ? 'Pure-Go'
                      : eng === 'backhaul'
                        ? 'SMUX v2'
                        : eng === 'rathole'
                          ? 'Rust Noise'
                          : 'Relay v3'}
                  </div>
                </button>
              ))}
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {isFa ? 'نام تانل' : 'Tunnel Name'}
              </label>
              <Input
                value={tunName}
                onChange={(e) => setTunName(e.target.value)}
                placeholder="tehran-to-frankfurt"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {isFa ? 'ترنسپورت' : 'Transport'}
              </label>
              <Select
                value={tunMode}
                onChange={(v) => setTunMode(v as TunnelMode)}
                options={transportOptions}
              />
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {isFa ? 'سرور ایران (mixel)' : 'Iran Relay (mixel)'}
              </label>
              <Select
                value={tunIranId}
                onChange={setTunIranId}
                options={iranOptions}
                placeholder={isFa ? 'انتخاب سرور ایران' : 'Select Iran Relay'}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {isFa ? 'سرور خارج (node_mix)' : 'Kharej VPN Node (node_mix)'}
              </label>
              <Select
                value={tunForeignId}
                onChange={(v) => {
                  setTunForeignId(v);
                  setTunInboundId('');
                }}
                options={foreignOptions}
                placeholder={isFa ? 'انتخاب سرور خارج' : 'Select Foreign Node'}
              />
            </div>
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {isFa ? 'اینباند متصل (اختیاری)' : 'Linked Inbound (Optional)'}
            </label>
            <Select
              value={tunInboundId}
              onChange={(v) => {
                setTunInboundId(v);
                const found = availableInbounds.find((i) => String(i.id) === v);
                if (found) {
                  setTunTargetPort(String(found.listen_port));
                  setTunCarryUdp(isUdpInboundProtocol(found.protocol));
                  setTunCarryTcp(true);
                }
              }}
              options={inboundOptions}
            />
          </div>

          <div className="grid gap-3 sm:grid-cols-3">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {isFa ? 'پورت ایران (ورودی کاربر)' : 'Iran Listen Port'}
              </label>
              <div className="flex gap-1.5">
                <Input
                  type="number"
                  dir="ltr"
                  value={tunListenPort}
                  onChange={(e) => setTunListenPort(e.target.value)}
                />
                <Button
                  size="sm"
                  variant="secondary"
                  type="button"
                  onClick={() => setTunListenPort(String(randomPort()))}
                >
                  <Dice5 className="h-3.5 w-3.5" />
                </Button>
              </div>
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {isFa ? 'پورت مقصد در خارج' : 'Kharej Target Port'}
              </label>
              <Input
                type="number"
                dir="ltr"
                value={tunTargetPort}
                onChange={(e) => setTunTargetPort(e.target.value)}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {isFa ? 'پورت ارتباطی (۰ = خودکار)' : 'Carrier Port (0 = Auto)'}
              </label>
              <Input
                type="number"
                dir="ltr"
                value={tunTransportPort}
                onChange={(e) => setTunTransportPort(e.target.value)}
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-5 rounded-xl border border-hairline bg-subtle/60 px-4 py-3">
            <Switch
              checked={tunCarryTcp}
              onChange={setTunCarryTcp}
              label="Carry TCP"
            />
            <Switch
              checked={tunCarryUdp}
              onChange={setTunCarryUdp}
              label="Carry UDP"
            />
            <Switch
              checked={tunAutoHost}
              onChange={setTunAutoHost}
              label={isFa ? 'ساخت خودکار Managed Host' : 'Auto-Create Managed Host'}
            />
          </div>

          <div className="space-y-2.5 rounded-lg border border-hairline bg-subtle/60 p-3">
            <Switch
              checked={tunSendProxyProto}
              onChange={setTunSendProxyProto}
              label={
                isFa
                  ? 'ارسال IP واقعی کاربر (PROXY Protocol)'
                  : 'Forward Real Client IP (PROXY Protocol)'
              }
            />
            {tunSendProxyProto && (
              <div className="grid gap-3 pt-1 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs text-inkMuted">
                    {isFa ? 'نسخه PROXY Protocol' : 'PROXY Protocol Version'}
                  </label>
                  <Select
                    value={tunProxyProtoVersion}
                    onChange={setTunProxyProtoVersion}
                    options={[
                      { value: '2', label: 'v2 (Binary - Recommended)' },
                      { value: '1', label: 'v1 (Text)' },
                    ]}
                  />
                </div>
                {tunInboundId && (
                  <div className="flex items-end pb-1">
                    <Switch
                      checked={tunSyncInboundProxy}
                      onChange={setTunSyncInboundProxy}
                      label={
                        isFa
                          ? 'فعال‌سازی همزمان Proxy Protocol روی اینباند متصل'
                          : 'Also enable Proxy Protocol Mode on linked Inbound'
                      }
                    />
                  </div>
                )}
              </div>
            )}
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {isFa ? 'پروفایل کارایی' : 'Performance Preset'}
              </label>
              <SegmentedControl
                value={tunPreset}
                onChange={(v) => setTunPreset(v as TunnelPreset)}
                options={[
                  { value: 'balanced', label: 'Balanced' },
                  { value: 'turbo', label: 'Turbo' },
                  { value: 'aggressive', label: 'Aggressive' },
                  { value: 'throughput', label: 'Throughput' },
                ]}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {isFa ? 'محدودیت حجم تانل (۰ = نامحدود)' : 'Traffic Limit (0 = Unlimited)'}
              </label>
              <UnitInput
                type="number"
                min={0}
                unit="GB"
                value={tunLimitGB}
                onChange={(e) => setTunLimitGB(e.target.value)}
              />
            </div>
          </div>

          <Accordion title={isFa ? 'تنظیمات پیشرفته' : 'Advanced Tuning'}>
            <div className="grid gap-3 sm:grid-cols-3">
              <div>
                <label className="mb-1 block text-xs text-inkMuted">MTU</label>
                <Input type="number" dir="ltr" value={tunMtu} onChange={(e) => setTunMtu(e.target.value)} />
              </div>
              <div>
                <label className="mb-1 block text-xs text-inkMuted">Heartbeat (s)</label>
                <Input type="number" dir="ltr" value={tunHeartbeat} onChange={(e) => setTunHeartbeat(e.target.value)} />
              </div>
              <div>
                <label className="mb-1 block text-xs text-inkMuted">Mux Conns</label>
                <Input type="number" dir="ltr" value={tunMuxConns} onChange={(e) => setTunMuxConns(e.target.value)} />
              </div>
              <div>
                <label className="mb-1 block text-xs text-inkMuted">Connection Pool</label>
                <Input type="number" dir="ltr" value={tunConnPool} onChange={(e) => setTunConnPool(e.target.value)} />
              </div>
              <div>
                <label className="mb-1 block text-xs text-inkMuted">Channel Size</label>
                <Input type="number" dir="ltr" value={tunChanSize} onChange={(e) => setTunChanSize(e.target.value)} />
              </div>
              <div>
                <label className="mb-1 block text-xs text-inkMuted">SNI / Camouflage Host</label>
                <Input dir="ltr" value={tunSni} onChange={(e) => setTunSni(e.target.value)} placeholder="cdn.example.com" />
              </div>
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs text-inkMuted">WebSocket Path</label>
                <Input dir="ltr" value={tunWsPath} onChange={(e) => setTunWsPath(e.target.value)} placeholder="/ws/auto" />
              </div>
              {tunEngine === 'native' && (
                <div>
                  <label className="mb-1 block text-xs text-inkMuted">
                    {isFa ? 'ترنسپورت جایگزین خودکار (>۳۰ ثانیه)' : 'Auto Fallback Transport (>30s)'}
                  </label>
                  <Select value={tunFallback} onChange={setTunFallback} options={fallbackOptions} />
                </div>
              )}
            </div>
            <Switch checked={tunNoDelay} onChange={setTunNoDelay} label="TCP_NODELAY (Low Latency)" />
          </Accordion>

          {tunError && (
            <div className="rounded-lg border border-[#ff453a]/30 bg-[#ff453a]/10 px-3.5 py-2.5 text-xs text-[#ff453a]">
              {tunError}
            </div>
          )}
        </div>
      </Modal>

      <Modal
        open={relayModalOpen}
        onClose={() => setRelayModalOpen(false)}
        title={isFa ? 'افزودن سرور ایران (mixel)' : 'Enroll Iran Relay (mixel)'}
        footer={
          <Button variant="secondary" onClick={() => setRelayModalOpen(false)}>
            {t.close}
          </Button>
        }
      >
        <div className="space-y-4">
          {!enrollData ? (
            <>
              <div>
                <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                  {isFa ? 'نام سرور ایران' : 'Iran Relay Name'}
                </label>
                <Input
                  value={relayName}
                  onChange={(e) => setRelayName(e.target.value)}
                  placeholder="ir-tehran-1"
                />
              </div>
              {enrollErr && (
                <div className="rounded-lg border border-[#ff453a]/30 bg-[#ff453a]/10 px-3 py-2 text-xs text-[#ff453a]">
                  {enrollErr}
                </div>
              )}
              <Button
                className="w-full"
                disabled={!relayName.trim() || createRelayTokenMutation.isPending}
                onClick={() =>
                  createRelayTokenMutation.mutate({
                    node_name: relayName.trim(),
                    target_type: 'mixel',
                  })
                }
              >
                {createRelayTokenMutation.isPending ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Shield className="h-4 w-4" />
                )}
                {isFa ? 'ساخت دستور نصب mTLS' : 'Generate mTLS Bootstrap Command'}
              </Button>
            </>
          ) : (
            <div className="space-y-3">
              <div className="flex items-center justify-between text-xs text-inkMuted">
                <span className="flex items-center gap-1.5">
                  <Terminal className="h-3.5 w-3.5 text-accent" />
                  {isFa ? 'این دستور را روی سرور ایران اجرا کنید:' : 'Run this command on your Iran server:'}
                </span>
                <span className="flex items-center gap-1 font-mono">
                  <Clock className="h-3.5 w-3.5" />
                  {Math.floor(remainingSec / 60)}:{String(remainingSec % 60).padStart(2, '0')}
                </span>
              </div>
              <pre
                dir="ltr"
                className="overflow-x-auto rounded-xl border border-hairline bg-panel p-3.5 font-mono text-xs text-accent"
              >
                {enrollData.command}
              </pre>
              <Button
                className="w-full"
                onClick={async () => {
                  const ok = await copyToClipboard(enrollData.command);
                  if (ok) {
                    setCopiedCmd(true);
                    window.setTimeout(() => setCopiedCmd(false), 2000);
                  }
                }}
              >
                {copiedCmd ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
                {copiedCmd ? t.copied : t.copy}
              </Button>
            </div>
          )}
        </div>
      </Modal>
    </div>
  );
}
