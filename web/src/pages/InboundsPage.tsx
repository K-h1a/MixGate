import React, { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  AlertTriangle,
  Check,
  Copy,
  Dice5,
  Info,
  KeyRound,
  LayoutGrid,
  Loader2,
  Pencil,
  Plus,
  Radio,
  RefreshCw,
  Send,
  Shield,
  Shuffle,
  Sliders,
  Sparkles,
  Table2,
  Trash2,
  UserPlus,
  Wifi,
  Zap,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { copyToClipboard } from '../lib/clipboard';
import { useI18n } from '../i18n/I18nContext';
import { cn, formatBytes } from '../lib/utils';
import {
  canAcceptProxyProtocol,
  canEnableReality,
  canEnableTls,
  canUseFlow,
  canUseRawHeader,
  extractHostFromTarget,
  generateAmneziaPreset,
  generateRandomShortId,
  getAvailableSecurityModes,
  REALITY_TARGET_PRESETS,
  reconcileSecurity,
  validateAmneziaParams,
  type AmneziaMode,
  type SecurityMode,
} from '../lib/xrayCapabilities';
import type { Admin, Inbound, InboundProtocol, RealityProbeResult } from '../types';
import { Badge, Button, Card, Input, Modal, UnitInput } from '../components/ui/Primitives';
import { Combobox, Select, type SelectOption } from '../components/ui/Select';
import { MultiSelect, TagChips } from '../components/ui/MultiSelect';
import { Accordion, SegmentedControl, Switch } from '../components/ui/Controls';
import { DateDurationPicker } from '../components/ui/DateDurationPicker';
import { AutoConfigModal } from '../components/AutoConfigModal';

interface InboundsPageProps {
  currentAdmin: Admin;
}

type ProtoCategory = 'kernel' | 'xray' | 'telegram' | 'classic';
type ModalTab = 'basic' | 'protocol' | 'security' | 'advanced';

const CATEGORY_PROTOCOLS: Record<ProtoCategory, { id: InboundProtocol; label: string; desc: string }[]> = {
  kernel: [
    { id: 'wireguard', label: 'WireGuard', desc: 'Kernel-space UDP' },
    { id: 'amneziawg', label: 'AmneziaWG', desc: 'Anti-DPI Kernel WG' },
  ],
  xray: [
    { id: 'vless', label: 'VLESS', desc: 'Reality / XHTTP / Vision' },
    { id: 'vmess', label: 'VMess', desc: 'AEAD Encrypted' },
    { id: 'trojan', label: 'Trojan', desc: 'TLS / Reality Proxy' },
    { id: 'shadowsocks', label: 'Shadowsocks', desc: 'SS-2022 & AEAD' },
    { id: 'hysteria2', label: 'Hysteria2', desc: 'QUIC + Salamander' },
    { id: 'socks5', label: 'SOCKS5', desc: 'Auth Proxy' },
    { id: 'http', label: 'HTTP', desc: 'HTTP Auth Proxy' },
    { id: 'dokodemo', label: 'Tunnel', desc: 'Dokodemo-door' },
  ],
  telegram: [{ id: 'mtproto', label: 'MTProto v2', desc: 'Fake-TLS + Sponsor' }],
  classic: [
    { id: 'l2tp_ipsec', label: 'L2TP/IPsec', desc: 'strongSwan + xl2tpd' },
    { id: 'ikev2', label: 'IKEv2', desc: 'EAP-MSCHAPv2' },
    { id: 'openvpn', label: 'OpenVPN', desc: 'UDP/TCP + .ovpn' },
  ],
};

const FAKE_TLS_PRESETS: SelectOption[] = [
  { value: 'www.google.com', label: 'www.google.com' },
  { value: 'cdn.cloudflare.com', label: 'cdn.cloudflare.com' },
  { value: 'www.microsoft.com', label: 'www.microsoft.com' },
  { value: 'www.apple.com', label: 'www.apple.com' },
  { value: 'www.wikipedia.org', label: 'www.wikipedia.org' },
];

const FINGERPRINT_OPTIONS: SelectOption[] = [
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
].map((fp) => ({ value: fp, label: fp }));

const TRANSPORT_OPTIONS: SelectOption[] = [
  { value: 'raw', label: 'RAW (TCP)', description: 'Standard TCP / Vision' },
  { value: 'xhttp', label: 'XHTTP (SplitHTTP)', description: 'CDN & DPI resistant' },
  { value: 'ws', label: 'WebSocket (WS)', description: 'CDN compatible' },
  { value: 'grpc', label: 'gRPC', description: 'HTTP/2 multiplexed' },
  { value: 'httpupgrade', label: 'HTTPUpgrade', description: 'Lightweight WS alternative' },
  { value: 'kcp', label: 'mKCP', description: 'UDP obfuscated transport' },
];

const FLOW_OPTIONS: SelectOption[] = [
  { value: '', label: 'None' },
  { value: 'xtls-rprx-vision', label: 'xtls-rprx-vision' },
  { value: 'xtls-rprx-vision-udp443', label: 'xtls-rprx-vision-udp443' },
];

const SS_METHODS: SelectOption[] = [
  { value: '2022-blake3-aes-128-gcm', label: '2022-blake3-aes-128-gcm' },
  { value: '2022-blake3-aes-256-gcm', label: '2022-blake3-aes-256-gcm' },
  { value: '2022-blake3-chacha20-poly1305', label: '2022-blake3-chacha20-poly1305' },
  { value: 'aes-256-gcm', label: 'aes-256-gcm' },
  { value: 'aes-128-gcm', label: 'aes-128-gcm' },
  { value: 'chacha20-ietf-poly1305', label: 'chacha20-ietf-poly1305' },
];

const ALPN_OPTIONS = [
  { value: 'h2', label: 'h2' },
  { value: 'http/1.1', label: 'http/1.1' },
  { value: 'h3', label: 'h3' },
];

const SNIFFING_DEST_OPTIONS = [
  { value: 'http', label: 'http' },
  { value: 'tls', label: 'tls' },
  { value: 'quic', label: 'quic' },
  { value: 'fakedns', label: 'fakedns' },
];

const XVER_OPTIONS: SelectOption[] = [
  { value: '0', label: '0 (Disabled)' },
  { value: '1', label: '1 (PROXY v1)' },
  { value: '2', label: '2 (PROXY v2)' },
];

const KCP_HEADER_OPTIONS: SelectOption[] = [
  { value: 'none', label: 'none' },
  { value: 'srtp', label: 'srtp (Video Call)' },
  { value: 'utp', label: 'utp (BitTorrent)' },
  { value: 'wechat-video', label: 'wechat-video' },
  { value: 'dtls', label: 'dtls (DTLS 1.2)' },
  { value: 'wireguard', label: 'wireguard' },
  { value: 'dns', label: 'dns' },
];

function categoryForProtocol(p: InboundProtocol): ProtoCategory {
  if (p === 'wireguard' || p === 'amneziawg') return 'kernel';
  if (p === 'mtproto') return 'telegram';
  if (p === 'l2tp_ipsec' || p === 'ikev2' || p === 'openvpn') return 'classic';
  return 'xray';
}

function defaultPortForProtocol(p: InboundProtocol): string {
  switch (p) {
    case 'wireguard':
    case 'amneziawg':
      return '51820';
    case 'vless':
    case 'trojan':
    case 'mtproto':
      return '443';
    case 'vmess':
      return '8443';
    case 'shadowsocks':
      return '8388';
    case 'hysteria2':
      return '9443';
    case 'socks5':
      return '1080';
    case 'http':
      return '8080';
    case 'l2tp_ipsec':
      return '1701';
    case 'ikev2':
      return '500';
    case 'openvpn':
      return '1194';
    default:
      return '20000';
  }
}

export function InboundsPage({ currentAdmin }: InboundsPageProps) {
  const { lang, t } = useI18n();
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const [nodeFilter, setNodeFilter] = useState<string>('');
  const [viewMode, setViewMode] = useState<'table' | 'cards'>('table');
  const [autoConfigOpen, setAutoConfigOpen] = useState(false);
  const [modalOpen, setModalOpen] = useState(false);
  const [activeTab, setActiveTab] = useState<ModalTab>('basic');
  const [editing, setEditing] = useState<Inbound | null>(null);
  const [formError, setFormError] = useState('');
  const [securityNotice, setSecurityNotice] = useState('');
  const [copiedKey, setCopiedKey] = useState('');

  const [category, setCategory] = useState<ProtoCategory>('xray');
  const [nodeId, setNodeId] = useState('');
  const [tag, setTag] = useState('');
  const [remark, setRemark] = useState('');
  const [protocol, setProtocol] = useState<InboundProtocol>('vless');
  const [listenIp, setListenIp] = useState('');
  const [listenPort, setListenPort] = useState('443');
  const [totalFlowGB, setTotalFlowGB] = useState('0');
  const [expiryDate, setExpiryDate] = useState('');
  const [trafficReset, setTrafficReset] = useState('never');
  const [enabled, setEnabled] = useState(true);

  const [wgIface, setWgIface] = useState('wg0');
  const [wgCidr, setWgCidr] = useState('10.66.66.1/24');
  const [wgMtu, setWgMtu] = useState('1420');
  const [wgDns, setWgDns] = useState('1.1.1.1, 8.8.8.8');
  const [wgPriv, setWgPriv] = useState('');
  const [wgPub, setWgPub] = useState('');

  const [awgMode, setAwgMode] = useState<AmneziaMode>('recommended');
  const [awgCustomize, setAwgCustomize] = useState(false);
  const [awgJc, setAwgJc] = useState('5');
  const [awgJmin, setAwgJmin] = useState('8');
  const [awgJmax, setAwgJmax] = useState('80');
  const [awgS1, setAwgS1] = useState('30');
  const [awgS2, setAwgS2] = useState('60');
  const [awgH1, setAwgH1] = useState('101101');
  const [awgH2, setAwgH2] = useState('202202');
  const [awgH3, setAwgH3] = useState('303303');
  const [awgH4, setAwgH4] = useState('404404');

  const [flow, setFlow] = useState('xtls-rprx-vision');
  const [ssMethod, setSsMethod] = useState('2022-blake3-aes-128-gcm');
  const [ssPassword, setSsPassword] = useState('');
  const [ssNetwork, setSsNetwork] = useState('tcp,udp');
  const [hy2Up, setHy2Up] = useState('100');
  const [hy2Down, setHy2Down] = useState('200');
  const [hy2Obfs, setHy2Obfs] = useState('none');
  const [hy2ObfsPass, setHy2ObfsPass] = useState('');
  const [hy2PortHop, setHy2PortHop] = useState('');
  const [dokoAddr, setDokoAddr] = useState('127.0.0.1');
  const [dokoPort, setDokoPort] = useState('80');

  const [network, setNetwork] = useState('raw');
  const [security, setSecurity] = useState<SecurityMode>('reality');
  const [rawHeaderType, setRawHeaderType] = useState('none');
  const [httpPath, setHttpPath] = useState('/');
  const [httpHost, setHttpHost] = useState('');
  const [xhttpMode, setXhttpMode] = useState('auto');
  const [xhttpPadding, setXhttpPadding] = useState('');
  const [grpcService, setGrpcService] = useState('grpc');
  const [grpcAuthority, setGrpcAuthority] = useState('');
  const [grpcMultiMode, setGrpcMultiMode] = useState(false);
  const [kcpHeaderType, setKcpHeaderType] = useState('none');
  const [kcpSeed, setKcpSeed] = useState('');

  const [tlsServerName, setTlsServerName] = useState('');
  const [tlsAlpn, setTlsAlpn] = useState<string[]>(['h2', 'http/1.1']);
  const [tlsMinVer, setTlsMinVer] = useState('1.2');
  const [tlsMaxVer, setTlsMaxVer] = useState('1.3');
  const [tlsFingerprint, setTlsFingerprint] = useState('chrome');
  const [tlsCertMode, setTlsCertMode] = useState<'panel' | 'file' | 'inline'>('panel');
  const [tlsCertFile, setTlsCertFile] = useState('');
  const [tlsKeyFile, setTlsKeyFile] = useState('');
  const [tlsCertInline, setTlsCertInline] = useState('');
  const [tlsKeyInline, setTlsKeyInline] = useState('');
  const [tlsOcsp, setTlsOcsp] = useState('3600');
  const [tlsRejectSni, setTlsRejectSni] = useState(false);
  const [tlsAllowInsecure, setTlsAllowInsecure] = useState(false);

  const [realityDest, setRealityDest] = useState('www.microsoft.com:443');
  const [realityServerNames, setRealityServerNames] = useState<string[]>(['www.microsoft.com']);
  const [realityClientSni, setRealityClientSni] = useState('www.microsoft.com');
  const [realityPriv, setRealityPriv] = useState('');
  const [realityPub, setRealityPub] = useState('');
  const [realityShortIds, setRealityShortIds] = useState<string[]>([]);
  const [realitySpiderX, setRealitySpiderX] = useState('/');
  const [realityFp, setRealityFp] = useState('chrome');
  const [realityShow, setRealityShow] = useState(false);
  const [realityXver, setRealityXver] = useState('0');
  const [realityMaxTimeDiff, setRealityMaxTimeDiff] = useState('0');
  const [realityMinClientVer, setRealityMinClientVer] = useState('');
  const [realityMaxClientVer, setRealityMaxClientVer] = useState('');

  const [probeResults, setProbeResults] = useState<RealityProbeResult[]>([]);
  const [probeSource, setProbeSource] = useState<'node' | 'master' | ''>('');
  const [probeSourceNodeName, setProbeSourceNodeName] = useState('');
  const [probing, setProbing] = useState(false);
  const [hasAutoScanned, setHasAutoScanned] = useState(false);

  const [sniffEnabled, setSniffEnabled] = useState(true);
  const [sniffDest, setSniffDest] = useState<string[]>(['http', 'tls', 'quic']);
  const [sniffMetadataOnly, setSniffMetadataOnly] = useState(false);
  const [sniffRouteOnly, setSniffRouteOnly] = useState(false);

  const [tcpFastOpen, setTcpFastOpen] = useState(false);
  const [tcpCongestion, setTcpCongestion] = useState('default');
  const [tproxyMode, setTproxyMode] = useState('off');
  const [sockoptMark, setSockoptMark] = useState('0');
  const [acceptProxyProto, setAcceptProxyProto] = useState(false);

  const [mtBareSecret, setMtBareSecret] = useState('');
  const [mtSecret, setMtSecret] = useState('');
  const [mtDecoy, setMtDecoy] = useState('www.google.com');
  const [mtAdTag, setMtAdTag] = useState('');
  const [mtPublicIPv4, setMtPublicIPv4] = useState('');

  const [l2tpPsk, setL2tpPsk] = useState('');
  const [ikeServerId, setIkeServerId] = useState('vpn.example.com');
  const [classicSubnet, setClassicSubnet] = useState('10.77.0.0/24');
  const [classicDns, setClassicDns] = useState('1.1.1.1, 8.8.8.8');
  const [ovpnTransport, setOvpnTransport] = useState('udp');
  const [ovpnCipher, setOvpnCipher] = useState('AES-256-GCM');
  const [ovpnDigest, setOvpnDigest] = useState('SHA256');
  const [ovpnTlsCrypt, setOvpnTlsCrypt] = useState('');

  const nodesQuery = useQuery({ queryKey: ['nodes'], queryFn: api.listNodes });
  const inboundsQuery = useQuery({
    queryKey: ['inbounds', nodeFilter],
    queryFn: () => api.listInbounds(nodeFilter ? Number(nodeFilter) : undefined),
  });

  const canManage = currentAdmin.role === 'super_admin' || currentAdmin.permissions.can_manage_inbounds;
  const canCreateClient = currentAdmin.role === 'super_admin' || currentAdmin.permissions.can_create_client;

  const createMutation = useMutation({
    mutationFn: api.createInbound,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['inbounds'] });
      setModalOpen(false);
    },
    onError: (err) => setFormError(err instanceof ApiError ? err.message : 'Failed to create inbound'),
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, payload }: { id: number; payload: Parameters<typeof api.updateInbound>[1] }) =>
      api.updateInbound(id, payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['inbounds'] });
      setModalOpen(false);
    },
    onError: (err) => setFormError(err instanceof ApiError ? err.message : 'Failed to update inbound'),
  });

  const deleteMutation = useMutation({
    mutationFn: api.deleteInbound,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['inbounds'] }),
  });

  const resetTrafficMutation = useMutation({
    mutationFn: api.resetInboundTraffic,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['inbounds'] }),
  });

  const applyAmneziaPreset = (mode: 'recommended' | 'stealth' | 'random') => {
    const p = generateAmneziaPreset(mode);
    setAwgJc(String(p.jc));
    setAwgJmin(String(p.jmin));
    setAwgJmax(String(p.jmax));
    setAwgS1(String(p.s1));
    setAwgS2(String(p.s2));
    setAwgH1(String(p.h1));
    setAwgH2(String(p.h2));
    setAwgH3(String(p.h3));
    setAwgH4(String(p.h4));
  };

  const awgErrors = useMemo(() => {
    if (protocol !== 'amneziawg') return [];
    return validateAmneziaParams(
      {
        jc: Number(awgJc),
        jmin: Number(awgJmin),
        jmax: Number(awgJmax),
        s1: Number(awgS1),
        s2: Number(awgS2),
        h1: Number(awgH1),
        h2: Number(awgH2),
        h3: Number(awgH3),
        h4: Number(awgH4),
      },
      lang,
    );
  }, [protocol, awgJc, awgJmin, awgJmax, awgS1, awgS2, awgH1, awgH2, awgH3, awgH4, lang]);

  const syncCompatState = (nextProto: InboundProtocol, nextNet: string, currentSec: SecurityMode) => {
    const effectiveNet = nextProto === 'hysteria2' ? 'raw' : nextNet;
    const { security: nextSec, changed } = reconcileSecurity(nextProto, effectiveNet, currentSec);
    setSecurity(nextSec);
    if (changed) {
      setSecurityNotice(t.inbounds.securityResetNotice);
    } else {
      setSecurityNotice('');
    }
    if (!canUseRawHeader(effectiveNet, nextSec)) {
      setRawHeaderType('none');
    }
    if (!canUseFlow(nextProto, effectiveNet, nextSec)) {
      setFlow('');
    }
    if (!canAcceptProxyProtocol(effectiveNet)) {
      setAcceptProxyProto(false);
    }
  };

  const selectProtocol = (nextProto: InboundProtocol) => {
    setProtocol(nextProto);
    setCategory(categoryForProtocol(nextProto));
    if (!editing) {
      setListenPort(defaultPortForProtocol(nextProto));
    }
    if (nextProto === 'amneziawg' && !editing) {
      setAwgMode('recommended');
      setAwgCustomize(false);
      applyAmneziaPreset('recommended');
    }
    if (nextProto === 'hysteria2') {
      setNetwork('raw');
      setSecurity('tls');
      setSecurityNotice('');
      setFlow('');
    } else if (nextProto === 'vless' && !editing) {
      setNetwork('raw');
      setSecurity('reality');
      setRawHeaderType('none');
      setFlow('xtls-rprx-vision');
      setSecurityNotice('');
    } else {
      syncCompatState(nextProto, network, security);
    }
  };

  const handleTransportChange = (nextNet: string) => {
    setNetwork(nextNet);
    syncCompatState(protocol, nextNet, security);
  };

  const handleSecurityChange = (nextSec: SecurityMode) => {
    setSecurity(nextSec);
    setSecurityNotice('');
    if (!canUseRawHeader(network, nextSec)) {
      setRawHeaderType('none');
    }
    if (!canUseFlow(protocol, network, nextSec)) {
      setFlow('');
    }
  };

  const runRealityProbe = async (customTargets?: string[]): Promise<RealityProbeResult[]> => {
    setProbing(true);
    setFormError('');
    try {
      const res = await api.probeReality({
        node_id: nodeId ? Number(nodeId) : undefined,
        targets: customTargets && customTargets.length > 0 ? customTargets : [],
        xver: Number(realityXver) || 0,
        timeout_ms: 3000,
      });
      setProbeSource(res.source);
      setProbeSourceNodeName(res.source_node_name ?? '');
      if (customTargets && customTargets.length > 0) {
        setProbeResults((prev) => {
          const byTarget = new Map<string, RealityProbeResult>();
          for (const item of prev) byTarget.set(item.target, item);
          for (const item of res.results) byTarget.set(item.target, item);
          return Array.from(byTarget.values()).sort((a, b) => {
            const aOpt = a.reachable && a.tls13 && a.h2 ? 1 : 0;
            const bOpt = b.reachable && b.tls13 && b.h2 ? 1 : 0;
            if (aOpt !== bOpt) return bOpt - aOpt;
            if (a.reachable !== b.reachable) return a.reachable ? -1 : 1;
            return a.ping_ms - b.ping_ms;
          });
        });
      } else {
        setProbeResults(res.results);
      }
      return res.results;
    } catch (err) {
      setFormError(err instanceof ApiError ? err.message : 'REALITY probe failed');
      return [];
    } finally {
      setProbing(false);
    }
  };

  const applyRealitySniAutoFill = async (rawTarget: string) => {
    const trimmed = rawTarget.trim();
    if (!trimmed) return;
    const host = extractHostFromTarget(trimmed);
    const normalizedDest = trimmed.includes(':') ? trimmed : `${host}:443`;
    setRealityDest(normalizedDest);
    if (host) {
      setRealityServerNames([host]);
      setRealityClientSni(host);
    }
    if (!realitySpiderX.trim()) {
      setRealitySpiderX('/');
    }
    if (!realityFp.trim()) {
      setRealityFp('chrome');
    }
    if (!realityPriv.trim() || !realityPub.trim() || realityShortIds.length === 0) {
      await runKeygen('reality');
    }
  };

  const handleAutoPickBestSni = async () => {
    let list = probeResults;
    if (list.length === 0) {
      list = await runRealityProbe();
    }
    const best =
      list.find((r) => r.reachable && r.tls13 && r.h2) ??
      list.find((r) => r.reachable) ??
      null;
    if (best) {
      await applyRealitySniAutoFill(best.target);
    }
  };

  const renderProbeBadges = (res?: RealityProbeResult) => {
    if (!res) return null;
    const pingTone = !res.reachable
      ? 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400'
      : res.ping_ms < 60
        ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
        : res.ping_ms <= 150
          ? 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400'
          : 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400';
    return (
      <span className="flex items-center gap-1 font-mono text-[10px]">
        <span className={cn('rounded border px-1.5 py-0.5 font-semibold', pingTone)}>
          {res.reachable ? `${res.ping_ms}ms` : t.offline}
        </span>
        {res.tls13 && (
          <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1 py-0.5 text-emerald-700 dark:text-emerald-400">
            TLS 1.3
          </span>
        )}
        {res.h2 && (
          <span className="rounded border border-sky-500/30 bg-sky-500/10 px-1 py-0.5 text-sky-700 dark:text-sky-400">
            H2
          </span>
        )}
      </span>
    );
  };

  const realityTargetOptions = useMemo<SelectOption[]>(() => {
    const byTarget = new Map<string, RealityProbeResult>();
    for (const r of probeResults) {
      byTarget.set(r.target, r);
    }
    if (probeResults.length > 0) {
      const seen = new Set<string>();
      const opts: SelectOption[] = [];
      for (const r of probeResults) {
        seen.add(r.target);
        opts.push({
          value: r.target,
          label: r.domain,
          description: r.cert_issuer || r.target,
          rightSlot: renderProbeBadges(r),
        });
      }
      for (const p of REALITY_TARGET_PRESETS) {
        if (!seen.has(p.value)) {
          opts.push(p);
        }
      }
      return opts;
    }
    return REALITY_TARGET_PRESETS;
  }, [probeResults, t.offline]);

  const currentTargetProbe = useMemo(() => {
    const trimmed = realityDest.trim();
    if (!trimmed) return undefined;
    const host = extractHostFromTarget(trimmed);
    const normalized = trimmed.includes(':') ? trimmed : `${host}:443`;
    return probeResults.find((r) => r.target === normalized || r.domain === host);
  }, [probeResults, realityDest]);

  const openCreate = () => {
    setEditing(null);
    setFormError('');
    setSecurityNotice('');
    setActiveTab('basic');
    const firstNode = (nodesQuery.data?.nodes ?? []).find((n) => n.node_role !== 'mixel');
    setNodeId(firstNode ? String(firstNode.id) : '');
    setTag('');
    setRemark('');
    setCategory('xray');
    setProtocol('vless');
    setListenIp('');
    setListenPort('443');
    setTotalFlowGB('0');
    setExpiryDate('');
    setTrafficReset('never');
    setEnabled(true);
    setNetwork('raw');
    setSecurity('reality');
    setRawHeaderType('none');
    setFlow('xtls-rprx-vision');
    setRealityDest('www.microsoft.com:443');
    setRealityServerNames(['www.microsoft.com']);
    setRealityClientSni('www.microsoft.com');
    setRealityPriv('');
    setRealityPub('');
    setRealityShortIds([]);
    setRealitySpiderX('/');
    setRealityFp('chrome');
    setRealityShow(false);
    setRealityXver('0');
    setRealityMaxTimeDiff('0');
    setRealityMinClientVer('');
    setRealityMaxClientVer('');
    setHasAutoScanned(false);
    setTlsCertMode('panel');
    setTlsOcsp('3600');
    setSniffEnabled(true);
    setSniffDest(['http', 'tls', 'quic']);
    setSniffMetadataOnly(false);
    setSniffRouteOnly(false);
    setAwgMode('recommended');
    setAwgCustomize(false);
    applyAmneziaPreset('recommended');
    setMtBareSecret('');
    setMtSecret('');
    setMtDecoy('www.google.com');
    setMtAdTag('');
    setModalOpen(true);
  };

  const openEdit = (inb: Inbound) => {
    setEditing(inb);
    setFormError('');
    setSecurityNotice('');
    setActiveTab('basic');
    setNodeId(String(inb.node_id));
    setTag(inb.tag);
    setRemark(inb.remark ?? '');
    setProtocol(inb.protocol);
    setCategory(categoryForProtocol(inb.protocol));
    setListenPort(String(inb.listen_port));
    setTrafficReset(inb.traffic_reset || 'never');
    setEnabled(inb.enabled);

    let p: Record<string, any> = {};
    try {
      p = JSON.parse(inb.settings_json || '{}');
    } catch {
      p = {};
    }

    setListenIp(String(p.listen_ip ?? ''));
    const gbFromCol = inb.total_bytes && inb.total_bytes > 0 ? Number((inb.total_bytes / (1024 * 1024 * 1024)).toFixed(2)) : Number(p.total_flow_gb ?? 0);
    setTotalFlowGB(String(gbFromCol));
    if (inb.expiry_time && inb.expiry_time > 0) {
      setExpiryDate(new Date(inb.expiry_time * 1000).toISOString().slice(0, 10));
    } else {
      setExpiryDate(String(p.expiry_date ?? ''));
    }

    setWgIface(String(p.interface_name ?? 'wg0'));
    setWgCidr(String(p.address_cidr ?? '10.66.66.1/24'));
    setWgMtu(String(p.mtu ?? 1420));
    setWgDns(String(p.dns ?? '1.1.1.1, 8.8.8.8'));
    setWgPriv(String(p.private_key ?? ''));
    setWgPub(String(p.public_key ?? ''));
    if (p.amnezia) {
      setAwgMode('custom');
      setAwgCustomize(true);
      setAwgJc(String(p.amnezia.jc ?? 5));
      setAwgJmin(String(p.amnezia.jmin ?? 8));
      setAwgJmax(String(p.amnezia.jmax ?? 80));
      setAwgS1(String(p.amnezia.s1 ?? 30));
      setAwgS2(String(p.amnezia.s2 ?? 60));
      setAwgH1(String(p.amnezia.h1 ?? 101101));
      setAwgH2(String(p.amnezia.h2 ?? 202202));
      setAwgH3(String(p.amnezia.h3 ?? 303303));
      setAwgH4(String(p.amnezia.h4 ?? 404404));
    }

    setFlow(String(p.flow ?? ''));
    setSsMethod(String(p.ss_method ?? '2022-blake3-aes-128-gcm'));
    setSsPassword(String(p.ss_password ?? ''));
    setSsNetwork(String(p.ss_network ?? 'tcp,udp'));
    setHy2Up(String(p.hysteria_up_mbps ?? 100));
    setHy2Down(String(p.hysteria_down_mbps ?? 200));
    setHy2Obfs(String(p.hysteria_obfs ?? 'none'));
    setHy2ObfsPass(String(p.hysteria_obfs_password ?? ''));
    setHy2PortHop(String(p.hysteria_port_hopping ?? ''));
    setDokoAddr(String(p.dokodemo_address ?? '127.0.0.1'));
    setDokoPort(String(p.dokodemo_port ?? 80));

    const st = p.stream ?? {};
    const loadedNet = String(st.network ?? 'raw');
    const loadedSec = (String(st.security ?? 'none') as SecurityMode);
    setNetwork(loadedNet);
    setSecurity(reconcileSecurity(inb.protocol, loadedNet, loadedSec).security);
    setRawHeaderType(String(st.raw?.header_type ?? 'none'));
    setHttpPath(String(st.ws?.path ?? st.xhttp?.path ?? st.httpupgrade?.path ?? st.raw?.http_path ?? '/'));
    setHttpHost(String(st.ws?.host ?? st.xhttp?.host ?? st.httpupgrade?.host ?? st.raw?.http_host ?? ''));
    setXhttpMode(String(st.xhttp?.mode ?? 'auto'));
    setXhttpPadding(String(st.xhttp?.x_padding_bytes ?? ''));
    setGrpcService(String(st.grpc?.service_name ?? 'grpc'));
    setGrpcAuthority(String(st.grpc?.authority ?? ''));
    setGrpcMultiMode(Boolean(st.grpc?.multi_mode));
    setKcpHeaderType(String(st.kcp?.header_type ?? 'none'));
    setKcpSeed(String(st.kcp?.seed ?? ''));

    setTlsServerName(String(st.tls?.server_name ?? ''));
    setTlsAlpn(Array.isArray(st.tls?.alpn) ? st.tls.alpn : ['h2', 'http/1.1']);
    setTlsMinVer(String(st.tls?.min_version ?? '1.2'));
    setTlsMaxVer(String(st.tls?.max_version ?? '1.3'));
    setTlsFingerprint(String(st.tls?.fingerprint ?? 'chrome'));
    setTlsCertMode((st.tls?.cert_mode as 'panel' | 'file' | 'inline') || (st.tls?.cert_inline ? 'inline' : st.tls?.cert_file ? 'file' : 'panel'));
    setTlsCertFile(String(st.tls?.cert_file ?? ''));
    setTlsKeyFile(String(st.tls?.key_file ?? ''));
    setTlsCertInline(String(st.tls?.cert_inline ?? ''));
    setTlsKeyInline(String(st.tls?.key_inline ?? ''));
    setTlsOcsp(String(st.tls?.ocsp_stapling ?? 3600));
    setTlsRejectSni(Boolean(st.tls?.reject_unknown_sni));
    setTlsAllowInsecure(Boolean(st.tls?.allow_insecure));

    setRealityDest(String(st.reality?.dest ?? 'www.microsoft.com:443'));
    const loadedServerNames = Array.isArray(st.reality?.server_names) ? st.reality.server_names : ['www.microsoft.com'];
    setRealityServerNames(loadedServerNames);
    setRealityClientSni(String(st.tls?.server_name || loadedServerNames[0] || 'www.microsoft.com'));
    setRealityPriv(String(st.reality?.private_key ?? ''));
    setRealityPub(String(st.reality?.public_key ?? ''));
    setRealityShortIds(Array.isArray(st.reality?.short_ids) ? st.reality.short_ids : []);
    setRealitySpiderX(String(st.reality?.spider_x ?? '/'));
    setRealityFp(String(st.reality?.fingerprint ?? 'chrome'));
    setRealityShow(Boolean(st.reality?.show));
    setRealityXver(String(st.reality?.xver ?? 0));
    setRealityMaxTimeDiff(String(st.reality?.max_time_diff ?? 0));
    setRealityMinClientVer(String(st.reality?.min_client_ver ?? ''));
    setRealityMaxClientVer(String(st.reality?.max_client_ver ?? ''));

    setSniffEnabled(p.sniffing ? Boolean(p.sniffing.enabled) : true);
    setSniffDest(Array.isArray(p.sniffing?.dest_override) ? p.sniffing.dest_override : ['http', 'tls', 'quic']);
    setSniffMetadataOnly(Boolean(p.sniffing?.metadata_only));
    setSniffRouteOnly(Boolean(p.sniffing?.route_only));

    setTcpFastOpen(Boolean(st.sockopt?.tcp_fast_open));
    setTcpCongestion(String(st.sockopt?.tcp_congestion ?? 'default'));
    setTproxyMode(String(st.sockopt?.tproxy ?? 'off'));
    setSockoptMark(String(st.sockopt?.mark ?? 0));
    setAcceptProxyProto(
      Boolean(
        inb.accept_proxy_protocol ||
          st.sockopt?.accept_proxy_protocol ||
          st.raw?.accept_proxy_protocol ||
          st.ws?.accept_proxy_protocol ||
          st.httpupgrade?.accept_proxy_protocol,
      ),
    );

    setMtBareSecret(String(p.bare_secret ?? ''));
    setMtSecret(String(p.secret ?? ''));
    setMtDecoy(String(p.fake_tls_domain ?? p.decoy_domain ?? 'www.google.com'));
    setMtAdTag(String(p.ad_tag ?? ''));
    setMtPublicIPv4(String(p.public_ipv4 ?? ''));

    setL2tpPsk(String(p.psk ?? ''));
    setIkeServerId(String(p.server_id ?? 'vpn.example.com'));
    setClassicSubnet(String(p.subnet_cidr ?? '10.77.0.0/24'));
    setClassicDns(String(p.dns ?? '1.1.1.1, 8.8.8.8'));
    setOvpnTransport(String(p.transport ?? 'udp'));
    setOvpnCipher(String(p.cipher ?? 'AES-256-GCM'));
    setOvpnDigest(String(p.auth_digest ?? 'SHA256'));
    setOvpnTlsCrypt(String(p.tls_crypt_key ?? ''));

    setModalOpen(true);
  };

  const runKeygen = async (
    type:
      | 'wireguard'
      | 'reality'
      | 'mtproto'
      | 'ss2022_16'
      | 'ss2022_32'
      | 'password'
      | 'psk'
      | 'openvpn_tlscrypt'
      | 'random_port',
  ) => {
    try {
      const res = await api.keygen({
        type,
        decoy_domain: mtDecoy,
      });
      if (type === 'wireguard') {
        setWgPriv(String(res.private_key ?? ''));
        setWgPub(String(res.public_key ?? ''));
      } else if (type === 'reality') {
        setRealityPriv(String(res.private_key ?? ''));
        setRealityPub(String(res.public_key ?? ''));
        if (Array.isArray(res.short_ids)) {
          setRealityShortIds(res.short_ids.map(String));
        } else if (res.short_id) {
          setRealityShortIds([String(res.short_id)]);
        }
      } else if (type === 'mtproto') {
        setMtBareSecret(String(res.bare_secret ?? ''));
        setMtSecret(String(res.full_secret ?? res.secret ?? ''));
      } else if (type === 'ss2022_16' || type === 'ss2022_32') {
        setSsPassword(String(res.password ?? ''));
      } else if (type === 'password') {
        setHy2ObfsPass(String(res.password ?? ''));
      } else if (type === 'psk') {
        setL2tpPsk(String(res.password ?? ''));
      } else if (type === 'openvpn_tlscrypt') {
        setOvpnTlsCrypt(String(res.tls_crypt_key ?? ''));
      } else if (type === 'random_port') {
        setListenPort(String(res.port ?? '20443'));
      }
    } catch (err) {
      setFormError(err instanceof ApiError ? err.message : 'Keygen failed');
    }
  };

  const handleCopy = async (key: string, val: string) => {
    const ok = await copyToClipboard(val);
    if (ok) {
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(''), 2000);
    }
  };

  const buildSettingsObject = (): Record<string, unknown> => {
    if (protocol === 'wireguard' || protocol === 'amneziawg') {
      const obj: Record<string, unknown> = {
        interface_name: wgIface.trim() || 'wg0',
        address_cidr: wgCidr.trim() || '10.66.66.1/24',
        mtu: Number(wgMtu) || 1420,
        dns: wgDns.trim() || '1.1.1.1, 8.8.8.8',
        private_key: wgPriv.trim(),
        public_key: wgPub.trim(),
      };
      if (protocol === 'amneziawg') {
        obj.amnezia = {
          jc: Number(awgJc),
          jmin: Number(awgJmin),
          jmax: Number(awgJmax),
          s1: Number(awgS1),
          s2: Number(awgS2),
          h1: Number(awgH1),
          h2: Number(awgH2),
          h3: Number(awgH3),
          h4: Number(awgH4),
        };
      }
      return obj;
    }

    if (protocol === 'mtproto') {
      return {
        bare_secret: mtBareSecret.trim(),
        fake_tls_domain: mtDecoy.trim() || 'www.google.com',
        secret: mtSecret.trim(),
        ad_tag: mtAdTag.trim(),
        public_ipv4: mtPublicIPv4.trim(),
      };
    }

    if (protocol === 'l2tp_ipsec') {
      return {
        psk: l2tpPsk.trim(),
        subnet_cidr: classicSubnet.trim() || '10.77.0.0/24',
        dns: classicDns.trim() || '1.1.1.1, 8.8.8.8',
        mtu: 1400,
      };
    }
    if (protocol === 'ikev2') {
      return {
        server_id: ikeServerId.trim() || 'vpn.example.com',
        subnet_cidr: classicSubnet.trim() || '10.78.0.0/24',
        dns: classicDns.trim() || '1.1.1.1',
        mtu: 1400,
      };
    }
    if (protocol === 'openvpn') {
      return {
        transport: ovpnTransport,
        cipher: ovpnCipher,
        auth_digest: ovpnDigest,
        subnet_cidr: classicSubnet.trim() || '10.79.0.0/24',
        dns: classicDns.trim() || '1.1.1.1',
        tls_crypt_key: ovpnTlsCrypt.trim(),
      };
    }

    const effectiveSec = reconcileSecurity(protocol, network, security).security;
    const effectiveFlow = canUseFlow(protocol, network, effectiveSec) ? flow : '';
    const effectiveRawHeader = canUseRawHeader(network, effectiveSec) ? rawHeaderType : 'none';
    const effectiveProxyProto = canAcceptProxyProtocol(network) ? acceptProxyProto : false;

    return {
      listen_ip: listenIp.trim(),
      total_flow_gb: Number(totalFlowGB) || 0,
      expiry_date: expiryDate.trim(),
      decryption: 'none',
      flow: effectiveFlow,
      ss_method: ssMethod,
      ss_password: ssPassword.trim(),
      ss_network: ssNetwork,
      hysteria_up_mbps: Number(hy2Up) || 100,
      hysteria_down_mbps: Number(hy2Down) || 200,
      hysteria_obfs: hy2Obfs,
      hysteria_obfs_password: hy2ObfsPass.trim(),
      hysteria_port_hopping: hy2PortHop.trim(),
      dokodemo_address: dokoAddr.trim(),
      dokodemo_port: Number(dokoPort) || 80,
      stream: {
        network: protocol === 'hysteria2' ? 'raw' : network,
        security: effectiveSec,
        raw: {
          header_type: effectiveRawHeader,
          http_path: effectiveRawHeader === 'http' ? httpPath.trim() : '',
          http_host: effectiveRawHeader === 'http' ? httpHost.trim() : '',
          accept_proxy_protocol: effectiveProxyProto,
        },
        xhttp: {
          path: httpPath.trim() || '/',
          host: httpHost.trim(),
          mode: xhttpMode,
          x_padding_bytes: xhttpPadding.trim(),
        },
        ws: {
          path: httpPath.trim() || '/',
          host: httpHost.trim(),
          accept_proxy_protocol: effectiveProxyProto,
        },
        grpc: {
          service_name: grpcService.trim() || 'grpc',
          authority: grpcAuthority.trim(),
          multi_mode: grpcMultiMode,
        },
        httpupgrade: {
          path: httpPath.trim() || '/',
          host: httpHost.trim(),
          accept_proxy_protocol: effectiveProxyProto,
        },
        kcp: {
          header_type: kcpHeaderType,
          seed: kcpSeed.trim(),
        },
        tls: {
          server_name: effectiveSec === 'reality' ? (realityClientSni.trim() || realityServerNames[0] || '') : tlsServerName.trim(),
          alpn: tlsAlpn,
          min_version: tlsMinVer,
          max_version: tlsMaxVer,
          fingerprint: tlsFingerprint,
          cert_mode: tlsCertMode,
          cert_file: tlsCertMode === 'file' ? tlsCertFile.trim() : '',
          key_file: tlsCertMode === 'file' ? tlsKeyFile.trim() : '',
          cert_inline: tlsCertMode === 'inline' ? tlsCertInline.trim() : '',
          key_inline: tlsCertMode === 'inline' ? tlsKeyInline.trim() : '',
          ocsp_stapling: Number(tlsOcsp) || 0,
          reject_unknown_sni: tlsRejectSni,
          allow_insecure: tlsAllowInsecure,
        },
        reality: {
          show: realityShow,
          dest: realityDest.trim() || 'www.microsoft.com:443',
          xver: Number(realityXver) || 0,
          server_names: realityServerNames.length > 0 ? realityServerNames : ['www.microsoft.com'],
          private_key: realityPriv.trim(),
          public_key: realityPub.trim(),
          short_ids: realityShortIds,
          spider_x: realitySpiderX.trim() || '/',
          max_time_diff: Number(realityMaxTimeDiff) || 0,
          min_client_ver: realityMinClientVer.trim(),
          max_client_ver: realityMaxClientVer.trim(),
          fingerprint: realityFp,
        },
        sockopt: {
          tcp_fast_open: tcpFastOpen,
          tproxy: tproxyMode,
          mark: Number(sockoptMark) || 0,
          tcp_congestion: tcpCongestion,
          accept_proxy_protocol: effectiveProxyProto,
        },
      },
      sniffing: {
        enabled: sniffEnabled,
        dest_override: sniffDest,
        metadata_only: sniffMetadataOnly,
        route_only: sniffRouteOnly,
      },
    };
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError('');
    if (!editing && !nodeId) {
      setFormError('Target node is required');
      setActiveTab('basic');
      return;
    }
    if (!tag.trim()) {
      setFormError('Remark / Tag is required');
      setActiveTab('basic');
      return;
    }
    if (protocol === 'amneziawg' && awgErrors.length > 0) {
      setFormError(awgErrors[0]);
      setActiveTab('security');
      return;
    }
    const settings = buildSettingsObject();
    const gbNum = Number(totalFlowGB);
    const totalBytesVal = Number.isFinite(gbNum) && gbNum > 0 ? Math.round(gbNum * 1024 * 1024 * 1024) : 0;
    let expiryUnix = 0;
    if (expiryDate.trim()) {
      const parsed = Date.parse(expiryDate.trim() + 'T23:59:59Z');
      if (!Number.isNaN(parsed) && parsed > 0) {
        expiryUnix = Math.floor(parsed / 1000);
      }
    }
    if (editing) {
      updateMutation.mutate({
        id: editing.id,
        payload: {
          tag: tag.trim(),
          remark: remark.trim(),
          protocol,
          listen_port: Number(listenPort),
          settings,
          accept_proxy_protocol: acceptProxyProto,
          total_bytes: totalBytesVal,
          expiry_time: expiryUnix,
          traffic_reset: trafficReset,
          enabled,
        },
      });
    } else {
      createMutation.mutate({
        node_id: Number(nodeId),
        tag: tag.trim(),
        remark: remark.trim(),
        protocol,
        listen_port: Number(listenPort),
        settings,
        accept_proxy_protocol: acceptProxyProto,
        total_bytes: totalBytesVal,
        expiry_time: expiryUnix,
        traffic_reset: trafficReset,
        enabled,
      });
    }
  };

  const engineBadge = (engine: Inbound['engine']) => {
    if (engine === 'kernel_wg') return <Badge tone="emerald">{t.inbounds.engineKernelWG}</Badge>;
    if (engine === 'xray') return <Badge tone="neutral">{t.inbounds.engineXray}</Badge>;
    if (engine === 'mtproto') return <Badge tone="amber">{t.inbounds.engineMTProto}</Badge>;
    return <Badge tone="neutral">{t.inbounds.engineClassicVPN}</Badge>;
  };

  const nodes = (nodesQuery.data?.nodes ?? []).filter((n) => n.node_role !== 'mixel');
  const inbounds = inboundsQuery.data?.inbounds ?? [];
  const isXrayProto = category === 'xray';
  const isXrayStreamProto = ['vless', 'vmess', 'trojan', 'shadowsocks'].includes(protocol);
  const availableSecModes = getAvailableSecurityModes(protocol, network);
  const hasSecurityTab =
    protocol === 'amneziawg' ||
    canEnableTls(protocol, network) ||
    canEnableReality(protocol, network);

  const modalTabs: { id: ModalTab; label: string }[] = useMemo(() => {
    const list: { id: ModalTab; label: string }[] = [
      { id: 'basic', label: t.inbounds.secBasic },
      {
        id: 'protocol',
        label: isXrayStreamProto ? `${t.inbounds.secProtocol} & ${t.inbounds.secTransport}` : t.inbounds.secProtocol,
      },
    ];
    if (hasSecurityTab) {
      list.push({
        id: 'security',
        label: protocol === 'amneziawg' ? 'AmneziaWG' : t.inbounds.secSecurity,
      });
    }
    if (isXrayProto) {
      list.push({ id: 'advanced', label: t.inbounds.secSniffing });
    }
    return list;
  }, [t, isXrayStreamProto, hasSecurityTab, protocol, isXrayProto]);

  const effectiveTab: ModalTab = modalTabs.some((tb) => tb.id === activeTab) ? activeTab : 'basic';

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <h1 className="text-xl font-semibold tracking-tight text-ink">{t.inbounds.title}</h1>
          <Badge tone="neutral" className="font-mono">
            {inbounds.length}
          </Badge>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="w-44">
            <Select
              value={nodeFilter}
              onChange={setNodeFilter}
              options={[
                { value: '', label: t.inbounds.allNodes },
                ...nodes.map((n) => ({ value: String(n.id), label: n.name })),
              ]}
            />
          </div>
          <div className="hidden rounded-lg border border-hairline bg-inset p-0.5 md:inline-flex">
            <button
              type="button"
              onClick={() => setViewMode('table')}
              title={lang === 'fa' ? 'نمای جدول' : 'Table View'}
              className={cn(
                'rounded-md px-2 py-1 text-xs transition-colors',
                viewMode === 'table' ? 'bg-elevated text-ink ring-1 ring-hairlineHover' : 'text-inkMuted hover:text-ink',
              )}
            >
              <Table2 className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={() => setViewMode('cards')}
              title={lang === 'fa' ? 'نمای کارت' : 'Card View'}
              className={cn(
                'rounded-md px-2 py-1 text-xs transition-colors',
                viewMode === 'cards' ? 'bg-elevated text-ink ring-1 ring-hairlineHover' : 'text-inkMuted hover:text-ink',
              )}
            >
              <LayoutGrid className="h-3.5 w-3.5" />
            </button>
          </div>
          {canManage && (
            <>
              <Button size="sm" variant="secondary" onClick={() => setAutoConfigOpen(true)}>
                <Sparkles className="h-3.5 w-3.5" />
                {t.autoconfig.button}
              </Button>
              <Button size="sm" onClick={openCreate}>
                <Plus className="h-3.5 w-3.5" />
                {t.inbounds.addInbound}
              </Button>
            </>
          )}
        </div>
      </div>

      <Card className={cn('overflow-hidden', viewMode === 'table' ? 'hidden md:block' : 'hidden')}>
        <div className="overflow-x-auto">
          <table className="w-full text-start text-xs">
            <thead>
              <tr className="h-9 border-b border-hairline bg-inset text-[11px] font-medium uppercase tracking-wider text-inkMuted">
                <th className="px-4 text-start">{lang === 'fa' ? 'نام / تگ' : 'Name / Tag'}</th>
                <th className="px-4 text-start">{lang === 'fa' ? 'سرور' : 'Node'}</th>
                <th className="px-4 text-start">{lang === 'fa' ? 'پروتکل' : 'Protocol'}</th>
                <th className="px-4 text-start">{lang === 'fa' ? 'پورت' : 'Port'}</th>
                <th className="px-4 text-start">{lang === 'fa' ? 'ترافیک' : 'Traffic'}</th>
                <th className="px-4 text-start">{t.inbounds.clientsCount}</th>
                <th className="px-4 text-start">{lang === 'fa' ? 'وضعیت' : 'Status'}</th>
                <th className="px-4 text-end">{lang === 'fa' ? 'عملیات' : 'Actions'}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-hairline">
              {inbounds.map((inb) => {
                const used = inb.used_bytes ?? 0;
                const total = inb.total_bytes ?? 0;
                const depleted = total > 0 && used >= total;
                const expired = Boolean(inb.expiry_time && inb.expiry_time > 0 && Date.now() / 1000 >= inb.expiry_time);
                const pct = total > 0 ? Math.min(100, Math.round((used / total) * 100)) : 0;
                return (
                <tr key={inb.id} className="h-12 transition-colors hover:bg-subtle/50">
                  <td className="px-4">
                    <div className="font-medium text-ink">{inb.remark || inb.tag}</div>
                    {inb.remark && inb.remark !== inb.tag && (
                      <div dir="ltr" className="font-mono text-[10px] text-inkMuted">{inb.tag}</div>
                    )}
                  </td>
                  <td className="px-4 text-inkSecondary">{inb.node_name}</td>
                  <td className="px-4">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge tone="neutral" className="font-mono">
                        {inb.protocol.toUpperCase()}
                      </Badge>
                      {engineBadge(inb.engine)}
                    </div>
                  </td>
                  <td className="px-4">
                    <span dir="ltr" className="font-mono text-ink">
                      :{inb.listen_port}
                    </span>
                  </td>
                  <td className="px-4">
                    <div className="min-w-[110px] space-y-1">
                      <div dir="ltr" className="font-mono text-[11px] text-inkSecondary">
                        {formatBytes(used)} / {total > 0 ? formatBytes(total) : '∞'}
                      </div>
                      {total > 0 && (
                        <div className="h-1.5 w-24 overflow-hidden rounded-full bg-hairline">
                          <div
                            className={`h-full rounded-full ${depleted ? 'bg-bad' : pct >= 80 ? 'bg-warn' : 'bg-accent'}`}
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      )}
                    </div>
                  </td>
                  <td className="px-4 font-mono text-inkSecondary">{inb.client_count}</td>
                  <td className="px-4">
                    <Badge tone={!inb.enabled ? 'neutral' : depleted || expired ? 'rose' : 'emerald'} dot>
                      {!inb.enabled
                        ? t.disabled
                        : depleted
                          ? lang === 'fa' ? 'تمام‌شده' : 'Depleted'
                          : expired
                            ? lang === 'fa' ? 'منقضی' : 'Expired'
                            : t.active}
                    </Badge>
                  </td>
                  <td className="px-4">
                    <div className="flex items-center justify-end gap-0.5">
                      {canCreateClient && (
                        <Button
                          size="sm"
                          variant="ghost"
                          className="h-7 w-7 p-0"
                          title={t.inbounds.quickAddClient}
                          onClick={() => navigate(`/clients?createInbound=${inb.id}`)}
                        >
                          <UserPlus className="h-3.5 w-3.5" />
                        </Button>
                      )}
                      {canManage && (
                        <>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 w-7 p-0"
                            title={lang === 'fa' ? 'صفر کردن ترافیک' : 'Reset Traffic'}
                            onClick={() => {
                              if (window.confirm(lang === 'fa' ? `ترافیک اینباند (${inb.remark || inb.tag}) صفر شود؟` : `Reset traffic for inbound (${inb.remark || inb.tag})?`)) {
                                resetTrafficMutation.mutate(inb.id);
                              }
                            }}
                          >
                            <RefreshCw className="h-3.5 w-3.5" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 w-7 p-0"
                            title={t.edit}
                            onClick={() => openEdit(inb)}
                          >
                            <Pencil className="h-3.5 w-3.5" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 w-7 p-0 hover:bg-bad/10 hover:text-bad"
                            title={t.delete}
                            onClick={() => {
                              if (window.confirm(`${t.confirmDelete} (${inb.tag})`)) {
                                deleteMutation.mutate(inb.id);
                              }
                            }}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        </>
                      )}
                    </div>
                  </td>
                </tr>
                );
              })}
              {inbounds.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center text-xs text-inkMuted">
                    {t.inbounds.noInbounds}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Card>

      <div className={cn('grid gap-3 md:grid-cols-2 xl:grid-cols-3', viewMode === 'table' && 'md:hidden')}>
        {inbounds.map((inb) => (
          <Card key={inb.id} className="flex flex-col justify-between p-4">
            <div className="space-y-3">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="text-sm font-semibold text-ink">{inb.tag}</div>
                  <div className="mt-0.5 text-xs text-inkMuted">
                    {inb.node_name} · <span dir="ltr" className="font-mono">:{inb.listen_port}</span>
                  </div>
                </div>
                <Badge tone={inb.enabled ? 'emerald' : 'neutral'} dot>
                  {inb.enabled ? t.active : t.disabled}
                </Badge>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <Badge tone="neutral" className="font-mono">{inb.protocol.toUpperCase()}</Badge>
                {engineBadge(inb.engine)}
                <Badge tone="neutral">
                  {t.inbounds.clientsCount}: <span className="font-mono">{inb.client_count}</span>
                </Badge>
              </div>
            </div>

            <div className="mt-4 flex flex-wrap items-center justify-end gap-1 border-t border-hairline pt-3">
              {canCreateClient && (
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => navigate(`/clients?createInbound=${inb.id}`)}
                >
                  <UserPlus className="h-3.5 w-3.5" />
                  {t.inbounds.quickAddClient}
                </Button>
              )}
              {canManage && (
                <>
                  <Button size="sm" variant="ghost" className="h-8 w-8 p-0" onClick={() => openEdit(inb)}>
                    <Pencil className="h-3.5 w-3.5" />
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-8 w-8 p-0 hover:bg-bad/10 hover:text-bad"
                    onClick={() => {
                      if (window.confirm(`${t.confirmDelete} (${inb.tag})`)) {
                        deleteMutation.mutate(inb.id);
                      }
                    }}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </>
              )}
            </div>
          </Card>
        ))}
        {inbounds.length === 0 && (
          <Card className="col-span-full p-8 text-center text-xs text-inkMuted">
            {t.inbounds.noInbounds}
          </Card>
        )}
      </div>

      <Modal
        open={modalOpen}
        size="3xl"
        fixedHeight
        noBodyPadding
        title={editing ? `${t.inbounds.editInbound}: ${editing.tag}` : t.inbounds.addInbound}
        headerExtra={
          <div className="flex items-center gap-1.5">
            <Badge tone="emerald" className="font-mono uppercase">
              {protocol}
            </Badge>
            {isXrayProto && (
              <Badge tone="neutral" className="font-mono uppercase">
                {network} · {security}
              </Badge>
            )}
          </div>
        }
        subHeader={
          <div className="flex items-center gap-1 overflow-x-auto px-5">
            {modalTabs.map((tb) => {
              const active = effectiveTab === tb.id;
              const hasErr = tb.id === 'security' && protocol === 'amneziawg' && awgErrors.length > 0;
              return (
                <button
                  key={tb.id}
                  type="button"
                  onClick={() => setActiveTab(tb.id)}
                  className={cn(
                    'relative whitespace-nowrap border-b-2 px-3 py-2.5 text-xs font-medium transition-colors',
                    active
                      ? 'border-accent text-ink'
                      : 'border-transparent text-inkMuted hover:text-ink',
                  )}
                >
                  <span className="flex items-center gap-1.5">
                    <span>{tb.label}</span>
                    {hasErr && <span className="h-1.5 w-1.5 rounded-full bg-rose-500" />}
                  </span>
                </button>
              );
            })}
          </div>
        }
        onClose={() => setModalOpen(false)}
        footer={
          <div className="flex w-full flex-wrap items-center justify-between gap-2">
            <div className="min-w-0 flex-1 text-xs">
              {formError && (
                <span className="text-rose-600 dark:text-rose-400">{formError}</span>
              )}
            </div>
            <div className="flex items-center gap-2">
              <Button type="button" variant="secondary" onClick={() => setModalOpen(false)}>
                {t.cancel}
              </Button>
              <Button
                type="submit"
                form="inbound-builder-form"
                disabled={
                  createMutation.isPending ||
                  updateMutation.isPending ||
                  (protocol === 'amneziawg' && awgErrors.length > 0)
                }
              >
                {editing ? t.saveChanges : t.create}
              </Button>
            </div>
          </div>
        }
      >
        <form id="inbound-builder-form" onSubmit={handleSubmit} className="space-y-4 p-5">
          {securityNotice && (
            <div className="flex items-center gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-400">
              <Info className="h-3.5 w-3.5 shrink-0" />
              <span>{securityNotice}</span>
            </div>
          )}

          {effectiveTab === 'basic' && (
            <div className="space-y-4">
              <div className="space-y-2.5 rounded-lg border border-hairline bg-panel p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-ink">{t.protocol}</span>
                  <SegmentedControl
                    value={category}
                    onChange={(v) => {
                      const cat = v as ProtoCategory;
                      setCategory(cat);
                      selectProtocol(CATEGORY_PROTOCOLS[cat][0].id);
                    }}
                    options={[
                      { value: 'xray', label: t.inbounds.catXrayProxy },
                      { value: 'kernel', label: t.inbounds.catKernelVPN },
                      { value: 'telegram', label: t.inbounds.catTelegram },
                      { value: 'classic', label: t.inbounds.catClassicVPN },
                    ]}
                  />
                </div>
                <div className="grid gap-1.5 sm:grid-cols-2 lg:grid-cols-4">
                  {CATEGORY_PROTOCOLS[category].map((item) => {
                    const active = protocol === item.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => selectProtocol(item.id)}
                        className={cn(
                          'flex flex-col items-start rounded-md border px-3 py-2 text-start transition-colors',
                          active
                            ? 'border-emerald-500/40 bg-emerald-500/10 text-ink'
                            : 'border-hairline bg-subtle text-inkSecondary hover:border-hairlineHover hover:text-ink',
                        )}
                      >
                        <span className="text-xs font-semibold">{item.label}</span>
                        <span className="mt-0.5 text-[11px] text-inkMuted">{item.desc}</span>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="grid gap-3.5 sm:grid-cols-2">
                {!editing && (
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.inbounds.selectNode}
                    </label>
                    <Select
                      value={nodeId}
                      onChange={setNodeId}
                      placeholder="--"
                      options={nodes.map((n) => ({
                        value: String(n.id),
                        label: n.name,
                        description: `${n.host} (${n.status})`,
                      }))}
                    />
                  </div>
                )}
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.inbounds.remarkTag}
                  </label>
                  <Input
                    required
                    value={tag}
                    onChange={(e) => setTag(e.target.value)}
                    placeholder={`${protocol}-main`}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {lang === 'fa' ? 'نام نمایشی / ریمارک (با پشتیبانی ایموجی)' : 'Display Remark (Emoji Supported)'}
                  </label>
                  <Input
                    value={remark}
                    onChange={(e) => setRemark(e.target.value)}
                    placeholder={lang === 'fa' ? '🇩🇪 آلمان ریلتی' : '🇩🇪 Germany Reality'}
                  />
                  <div className="mt-1 flex flex-wrap gap-1">
                    {['🇩🇪', '🇳🇱', '🇺🇸', '🇫🇷', '🇫🇮', '🇹🇷', '🇬🇧', '🇸🇬', '⚡', '🚀', '🛡️', '🔥'].map((em) => (
                      <button
                        key={em}
                        type="button"
                        onClick={() => setRemark((prev) => (prev ? `${em} ${prev}` : `${em} `))}
                        className="rounded border border-hairline bg-subtle px-1.5 py-0.5 text-xs hover:border-hairlineHover"
                      >
                        {em}
                      </button>
                    ))}
                  </div>
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.inbounds.listenIp}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono"
                    value={listenIp}
                    onChange={(e) => setListenIp(e.target.value)}
                    placeholder={t.inbounds.listenIpPlaceholder}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.inbounds.listenPort}
                  </label>
                  <div className="flex gap-1.5">
                    <Input
                      type="number"
                      min={1}
                      max={65535}
                      required
                      dir="ltr"
                      className="font-mono"
                      value={listenPort}
                      onChange={(e) => setListenPort(e.target.value)}
                    />
                    <Button
                      type="button"
                      size="sm"
                      variant="secondary"
                      onClick={() => runKeygen('random_port')}
                      title={t.inbounds.randomPort}
                    >
                      <Dice5 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.inbounds.totalFlow}
                  </label>
                  <UnitInput
                    unit="GB"
                    type="number"
                    min={0}
                    step="0.5"
                    value={totalFlowGB}
                    onChange={(e) => setTotalFlowGB(e.target.value)}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.inbounds.expiryDate}
                  </label>
                  <DateDurationPicker value={expiryDate} onChange={setExpiryDate} />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {lang === 'fa' ? 'زمان‌بندی ریست ترافیک' : 'Traffic Reset Schedule'}
                  </label>
                  <Select
                    value={trafficReset}
                    onChange={setTrafficReset}
                    options={[
                      { value: 'never', label: lang === 'fa' ? 'هرگز' : 'Never' },
                      { value: 'daily', label: lang === 'fa' ? 'روزانه' : 'Daily' },
                      { value: 'weekly', label: lang === 'fa' ? 'هفتگی' : 'Weekly' },
                      { value: 'monthly', label: lang === 'fa' ? 'ماهانه' : 'Monthly' },
                    ]}
                  />
                </div>
              </div>

              <div className="pt-1">
                <Switch checked={enabled} onChange={setEnabled} label={t.enabled} />
              </div>
            </div>
          )}

          {effectiveTab === 'protocol' && (
            <div className="space-y-4">
              {(protocol === 'wireguard' || protocol === 'amneziawg') && (
                <div className="space-y-3.5">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2 text-xs font-semibold text-ink">
                      <Wifi className="h-3.5 w-3.5 text-emerald-500" />
                      <span>{protocol === 'amneziawg' ? 'AmneziaWG' : 'WireGuard'}</span>
                      {protocol === 'amneziawg' && (
                        <span className="font-normal text-inkMuted">— {t.inbounds.awgSubtitle}</span>
                      )}
                    </div>
                    <Button type="button" size="sm" variant="secondary" onClick={() => runKeygen('wireguard')}>
                      <KeyRound className="h-3.5 w-3.5" />
                      {t.inbounds.generateWG}
                    </Button>
                  </div>
                  <div className="grid gap-3.5 sm:grid-cols-2">
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.wgInterface}</label>
                      <Input dir="ltr" className="font-mono" value={wgIface} onChange={(e) => setWgIface(e.target.value)} />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.wgAddress}</label>
                      <Input dir="ltr" className="font-mono" value={wgCidr} onChange={(e) => setWgCidr(e.target.value)} />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.wgMTU}</label>
                      <UnitInput unit="B" type="number" value={wgMtu} onChange={(e) => setWgMtu(e.target.value)} />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.wgDNS}</label>
                      <Input dir="ltr" className="font-mono" value={wgDns} onChange={(e) => setWgDns(e.target.value)} />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.wgPrivateKey}</label>
                      <Input dir="ltr" className="font-mono text-xs" value={wgPriv} onChange={(e) => setWgPriv(e.target.value)} />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.wgPublicKey}</label>
                      <Input dir="ltr" className="font-mono text-xs" value={wgPub} onChange={(e) => setWgPub(e.target.value)} />
                    </div>
                  </div>
                </div>
              )}

              {isXrayStreamProto && (
                <div className="space-y-4">
                  <div className="grid gap-3.5 sm:grid-cols-2">
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">
                        {t.inbounds.transport}
                      </label>
                      <Select
                        value={network}
                        onChange={handleTransportChange}
                        options={TRANSPORT_OPTIONS}
                      />
                    </div>
                    {canUseFlow(protocol, network, security) && (
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">
                          {t.inbounds.flow}
                        </label>
                        <Select value={flow} onChange={setFlow} options={FLOW_OPTIONS} />
                      </div>
                    )}
                  </div>

                  {protocol === 'shadowsocks' && (
                    <div className="grid gap-3.5 rounded-lg border border-hairline bg-panel p-3.5 sm:grid-cols-3">
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.ssMethod}</label>
                        <Select value={ssMethod} onChange={setSsMethod} options={SS_METHODS} />
                      </div>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.ssPassword}</label>
                        <div className="flex gap-1.5">
                          <Input dir="ltr" className="font-mono text-xs" value={ssPassword} onChange={(e) => setSsPassword(e.target.value)} />
                          <Button
                            type="button"
                            size="sm"
                            variant="secondary"
                            onClick={() =>
                              runKeygen(ssMethod.includes('256') || ssMethod.includes('chacha') ? 'ss2022_32' : 'ss2022_16')
                            }
                          >
                            <KeyRound className="h-3.5 w-3.5" />
                          </Button>
                        </div>
                      </div>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.ssNetwork}</label>
                        <Select
                          value={ssNetwork}
                          onChange={setSsNetwork}
                          options={[
                            { value: 'tcp,udp', label: 'TCP + UDP' },
                            { value: 'tcp', label: 'TCP only' },
                            { value: 'udp', label: 'UDP only' },
                          ]}
                        />
                      </div>
                    </div>
                  )}

                  {network === 'raw' && canUseRawHeader(network, security) && (
                    <div className="grid gap-3.5 rounded-lg border border-hairline bg-panel p-3.5 sm:grid-cols-3">
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.rawHeaderType}</label>
                        <Select
                          value={rawHeaderType}
                          onChange={setRawHeaderType}
                          options={[
                            { value: 'none', label: 'None' },
                            { value: 'http', label: 'HTTP' },
                          ]}
                        />
                      </div>
                      {rawHeaderType === 'http' && (
                        <>
                          <div>
                            <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.wsPath}</label>
                            <Input dir="ltr" className="font-mono" value={httpPath} onChange={(e) => setHttpPath(e.target.value)} />
                          </div>
                          <div>
                            <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.hostHeader}</label>
                            <Input dir="ltr" className="font-mono" value={httpHost} onChange={(e) => setHttpHost(e.target.value)} />
                          </div>
                        </>
                      )}
                    </div>
                  )}

                  {network === 'xhttp' && (
                    <div className="grid gap-3.5 rounded-lg border border-hairline bg-panel p-3.5 sm:grid-cols-2">
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.wsPath}</label>
                        <Input dir="ltr" className="font-mono" value={httpPath} onChange={(e) => setHttpPath(e.target.value)} placeholder="/" />
                      </div>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.hostHeader}</label>
                        <Input dir="ltr" className="font-mono" value={httpHost} onChange={(e) => setHttpHost(e.target.value)} />
                      </div>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.xhttpMode}</label>
                        <Select
                          value={xhttpMode}
                          onChange={setXhttpMode}
                          options={[
                            { value: 'auto', label: 'auto' },
                            { value: 'packet-up', label: 'packet-up' },
                            { value: 'stream-up', label: 'stream-up' },
                            { value: 'stream-one', label: 'stream-one' },
                          ]}
                        />
                      </div>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.xhttpPadding}</label>
                        <Input dir="ltr" className="font-mono" value={xhttpPadding} onChange={(e) => setXhttpPadding(e.target.value)} placeholder="100-1000" />
                      </div>
                    </div>
                  )}

                  {(network === 'ws' || network === 'httpupgrade') && (
                    <div className="grid gap-3.5 rounded-lg border border-hairline bg-panel p-3.5 sm:grid-cols-2">
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.wsPath}</label>
                        <Input dir="ltr" className="font-mono" value={httpPath} onChange={(e) => setHttpPath(e.target.value)} placeholder="/" />
                      </div>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.hostHeader}</label>
                        <Input dir="ltr" className="font-mono" value={httpHost} onChange={(e) => setHttpHost(e.target.value)} />
                      </div>
                    </div>
                  )}

                  {network === 'grpc' && (
                    <div className="grid gap-3.5 rounded-lg border border-hairline bg-panel p-3.5 sm:grid-cols-2">
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.grpcService}</label>
                        <Input dir="ltr" className="font-mono" value={grpcService} onChange={(e) => setGrpcService(e.target.value)} />
                      </div>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.grpcAuthority}</label>
                        <Input dir="ltr" className="font-mono" value={grpcAuthority} onChange={(e) => setGrpcAuthority(e.target.value)} />
                      </div>
                      <div className="sm:col-span-2">
                        <Switch checked={grpcMultiMode} onChange={setGrpcMultiMode} label={t.inbounds.grpcMultiMode} />
                      </div>
                    </div>
                  )}

                  {network === 'kcp' && (
                    <div className="grid gap-3.5 rounded-lg border border-hairline bg-panel p-3.5 sm:grid-cols-2">
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.rawHeaderType}</label>
                        <Select value={kcpHeaderType} onChange={setKcpHeaderType} options={KCP_HEADER_OPTIONS} />
                      </div>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">Seed</label>
                        <Input dir="ltr" className="font-mono" value={kcpSeed} onChange={(e) => setKcpSeed(e.target.value)} />
                      </div>
                    </div>
                  )}

                  {canAcceptProxyProtocol(network) && (
                    <div className="space-y-1.5">
                      <Switch
                        checked={acceptProxyProto}
                        onChange={setAcceptProxyProto}
                        label={
                          lang === 'fa'
                            ? 'حالت Proxy Protocol (دریافت IP واقعی از تانل)'
                            : 'Proxy Protocol Mode (Receive Real IP from Tunnel)'
                        }
                      />
                      {acceptProxyProto && (
                        <p className="text-[11px] text-amber-500">
                          {lang === 'fa'
                            ? 'توجه: تا زمانی که این حالت فعال است، اتصال مستقیم بدون تانل به این اینباند کار نخواهد کرد.'
                            : 'Note: Direct non-tunneled connections will not work while Proxy Protocol Mode is enabled.'}
                        </p>
                      )}
                    </div>
                  )}
                </div>
              )}

              {protocol === 'hysteria2' && (
                <div className="grid gap-3.5 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.hy2Up}</label>
                    <UnitInput unit="Mbps" type="number" value={hy2Up} onChange={(e) => setHy2Up(e.target.value)} />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.hy2Down}</label>
                    <UnitInput unit="Mbps" type="number" value={hy2Down} onChange={(e) => setHy2Down(e.target.value)} />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.hy2Obfs}</label>
                    <Select
                      value={hy2Obfs}
                      onChange={setHy2Obfs}
                      options={[
                        { value: 'none', label: 'None' },
                        { value: 'salamander', label: 'Salamander' },
                      ]}
                    />
                  </div>
                  {hy2Obfs === 'salamander' && (
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.hy2ObfsPass}</label>
                      <div className="flex gap-1.5">
                        <Input dir="ltr" className="font-mono text-xs" value={hy2ObfsPass} onChange={(e) => setHy2ObfsPass(e.target.value)} />
                        <Button type="button" size="sm" variant="secondary" onClick={() => runKeygen('password')}>
                          <KeyRound className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </div>
                  )}
                  <div className="sm:col-span-2">
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.hy2PortHop}</label>
                    <Input dir="ltr" className="font-mono" value={hy2PortHop} onChange={(e) => setHy2PortHop(e.target.value)} placeholder="20000-30000" />
                  </div>
                </div>
              )}

              {protocol === 'dokodemo' && (
                <div className="grid gap-3.5 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.dokodemoAddr}</label>
                    <Input dir="ltr" className="font-mono" value={dokoAddr} onChange={(e) => setDokoAddr(e.target.value)} />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.dokodemoPort}</label>
                    <Input dir="ltr" type="number" className="font-mono" value={dokoPort} onChange={(e) => setDokoPort(e.target.value)} />
                  </div>
                </div>
              )}

              {(protocol === 'socks5' || protocol === 'http') && (
                <div className="rounded-md border border-hairline bg-panel p-3.5 text-xs text-inkMuted">
                  {protocol.toUpperCase()} authentication accounts are managed per-client in the Client section.
                </div>
              )}

              {protocol === 'mtproto' && (
                <div className="space-y-3.5">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2 text-xs font-semibold text-ink">
                      <Send className="h-3.5 w-3.5 text-emerald-500" />
                      <span>MTProto v2 Fake-TLS</span>
                    </div>
                    <Button type="button" size="sm" variant="secondary" onClick={() => runKeygen('mtproto')}>
                      <Zap className="h-3.5 w-3.5" />
                      {t.inbounds.generateMTProto}
                    </Button>
                  </div>
                  <div className="grid gap-3.5 sm:grid-cols-2">
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.decoyDomain}</label>
                      <Combobox value={mtDecoy} onChange={setMtDecoy} options={FAKE_TLS_PRESETS} dir="ltr" />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.publicIPv4}</label>
                      <Input dir="ltr" className="font-mono" value={mtPublicIPv4} onChange={(e) => setMtPublicIPv4(e.target.value)} placeholder="auto" />
                    </div>
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.mtprotoBareSecret}</label>
                    <div className="flex gap-1.5">
                      <Input dir="ltr" className="font-mono text-xs" value={mtBareSecret} onChange={(e) => setMtBareSecret(e.target.value)} />
                      <Button type="button" size="sm" variant="secondary" onClick={() => handleCopy('mt_bare', mtBareSecret)}>
                        {copiedKey === 'mt_bare' ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                      </Button>
                    </div>
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.mtprotoSecret}</label>
                    <Input dir="ltr" className="font-mono text-xs" value={mtSecret} onChange={(e) => setMtSecret(e.target.value)} />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.mtprotoAdTag}</label>
                    <Input dir="ltr" className="font-mono text-xs" value={mtAdTag} onChange={(e) => setMtAdTag(e.target.value)} placeholder="32-char hex" />
                    <p className="mt-1 text-[11px] text-inkMuted">{t.inbounds.mtprotoAdTagHint}</p>
                  </div>
                </div>
              )}

              {(protocol === 'l2tp_ipsec' || protocol === 'ikev2' || protocol === 'openvpn') && (
                <div className="grid gap-3.5 sm:grid-cols-2">
                  {protocol === 'l2tp_ipsec' && (
                    <div className="sm:col-span-2">
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.l2tpPsk}</label>
                      <div className="flex gap-1.5">
                        <Input dir="ltr" className="font-mono text-xs" value={l2tpPsk} onChange={(e) => setL2tpPsk(e.target.value)} />
                        <Button type="button" size="sm" variant="secondary" onClick={() => runKeygen('psk')}>
                          <KeyRound className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </div>
                  )}
                  {protocol === 'ikev2' && (
                    <div className="sm:col-span-2">
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.ikev2ServerId}</label>
                      <Input dir="ltr" className="font-mono" value={ikeServerId} onChange={(e) => setIkeServerId(e.target.value)} />
                    </div>
                  )}
                  {protocol === 'openvpn' && (
                    <>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.ovpnTransport}</label>
                        <Select
                          value={ovpnTransport}
                          onChange={setOvpnTransport}
                          options={[
                            { value: 'udp', label: 'UDP' },
                            { value: 'tcp', label: 'TCP' },
                          ]}
                        />
                      </div>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.ovpnCipher}</label>
                        <Select
                          value={ovpnCipher}
                          onChange={setOvpnCipher}
                          options={[
                            { value: 'AES-256-GCM', label: 'AES-256-GCM' },
                            { value: 'AES-128-GCM', label: 'AES-128-GCM' },
                            { value: 'CHACHA20-POLY1305', label: 'CHACHA20-POLY1305' },
                          ]}
                        />
                      </div>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.ovpnDigest}</label>
                        <Select
                          value={ovpnDigest}
                          onChange={setOvpnDigest}
                          options={[
                            { value: 'SHA256', label: 'SHA256' },
                            { value: 'SHA512', label: 'SHA512' },
                          ]}
                        />
                      </div>
                      <div className="sm:col-span-2">
                        <div className="mb-1 flex items-center justify-between">
                          <label className="text-xs font-medium text-inkSecondary">{t.inbounds.ovpnTlsCrypt}</label>
                          <Button type="button" size="sm" variant="secondary" onClick={() => runKeygen('openvpn_tlscrypt')}>
                            <KeyRound className="h-3.5 w-3.5" />
                            {t.inbounds.generateTlsCrypt}
                          </Button>
                        </div>
                        <textarea
                          dir="ltr"
                          rows={3}
                          value={ovpnTlsCrypt}
                          onChange={(e) => setOvpnTlsCrypt(e.target.value)}
                          className="w-full rounded-md border border-hairline bg-subtle p-2.5 font-mono text-[11px] text-ink focus:border-accent focus:outline-none"
                        />
                      </div>
                    </>
                  )}
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.subnetCidr}</label>
                    <Input dir="ltr" className="font-mono" value={classicSubnet} onChange={(e) => setClassicSubnet(e.target.value)} />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.wgDNS}</label>
                    <Input dir="ltr" className="font-mono" value={classicDns} onChange={(e) => setClassicDns(e.target.value)} />
                  </div>
                </div>
              )}
            </div>
          )}

          {effectiveTab === 'security' && protocol === 'amneziawg' && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-hairline bg-panel p-3.5">
                <div>
                  <div className="flex items-center gap-2 text-sm font-semibold text-ink">
                    <Shield className="h-4 w-4 text-emerald-500" />
                    <span>AmneziaWG</span>
                  </div>
                  <div className="text-xs text-inkMuted">{t.inbounds.awgSubtitle}</div>
                </div>
                <SegmentedControl
                  value={awgMode}
                  onChange={(v) => {
                    const m = v as AmneziaMode;
                    setAwgMode(m);
                    if (m === 'recommended') {
                      setAwgCustomize(false);
                      applyAmneziaPreset('recommended');
                    } else if (m === 'stealth') {
                      setAwgCustomize(true);
                      applyAmneziaPreset('stealth');
                    } else {
                      setAwgCustomize(true);
                    }
                  }}
                  options={[
                    { value: 'recommended', label: t.inbounds.awgModeRecommended },
                    { value: 'stealth', label: t.inbounds.awgModeStealth },
                    { value: 'custom', label: t.inbounds.awgModeCustom },
                  ]}
                />
              </div>

              {awgMode === 'recommended' && !awgCustomize && (
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-3.5">
                  <div dir="ltr" className="flex flex-wrap gap-2 font-mono text-xs text-inkSecondary">
                    <span>Jc={awgJc}</span>
                    <span>·</span>
                    <span>Jmin={awgJmin}B</span>
                    <span>·</span>
                    <span>Jmax={awgJmax}B</span>
                    <span>·</span>
                    <span>S1={awgS1}B</span>
                    <span>·</span>
                    <span>S2={awgS2}B</span>
                    <span>·</span>
                    <span>H1–H4=unique</span>
                  </div>
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    onClick={() => setAwgCustomize(true)}
                  >
                    <Sliders className="h-3.5 w-3.5" />
                    {t.inbounds.awgCustomizeToggle}
                  </Button>
                </div>
              )}

              {(awgMode !== 'recommended' || awgCustomize) && (
                <div className="space-y-4">
                  <div className="flex items-center justify-between">
                    {awgMode === 'recommended' ? (
                      <Switch
                        checked={awgCustomize}
                        onChange={setAwgCustomize}
                        label={t.inbounds.awgCustomizeToggle}
                      />
                    ) : (
                      <span className="text-xs font-semibold text-ink">{t.inbounds.awgMode}</span>
                    )}
                    <Button
                      type="button"
                      size="sm"
                      variant="secondary"
                      onClick={() => applyAmneziaPreset('random')}
                    >
                      <Shuffle className="h-3.5 w-3.5" />
                      {t.inbounds.awgRandomizeSafe}
                    </Button>
                  </div>

                  <div className="grid gap-3.5 sm:grid-cols-2">
                    <div className="space-y-1">
                      <div className="flex items-center justify-between">
                        <label className="text-xs font-medium text-ink">{t.inbounds.awgJcLabel}</label>
                        <Badge tone="neutral" className="font-mono">Jc</Badge>
                      </div>
                      <UnitInput
                        unit="packets"
                        type="number"
                        min={1}
                        max={128}
                        value={awgJc}
                        onChange={(e) => setAwgJc(e.target.value)}
                      />
                      <p className="text-[11px] text-inkMuted">{t.inbounds.awgJcDesc}</p>
                    </div>

                    <div className="space-y-1">
                      <div className="flex items-center justify-between">
                        <label className="text-xs font-medium text-ink">{t.inbounds.awgJminLabel}</label>
                        <Badge tone="neutral" className="font-mono">Jmin</Badge>
                      </div>
                      <UnitInput
                        unit="B"
                        type="number"
                        min={0}
                        max={1279}
                        value={awgJmin}
                        onChange={(e) => setAwgJmin(e.target.value)}
                      />
                      <p className="text-[11px] text-inkMuted">{t.inbounds.awgJminDesc}</p>
                    </div>

                    <div className="space-y-1">
                      <div className="flex items-center justify-between">
                        <label className="text-xs font-medium text-ink">{t.inbounds.awgJmaxLabel}</label>
                        <Badge tone="neutral" className="font-mono">Jmax</Badge>
                      </div>
                      <UnitInput
                        unit="B"
                        type="number"
                        min={1}
                        max={1280}
                        value={awgJmax}
                        onChange={(e) => setAwgJmax(e.target.value)}
                      />
                      <p className="text-[11px] text-inkMuted">{t.inbounds.awgJmaxDesc}</p>
                    </div>

                    <div className="space-y-1">
                      <div className="flex items-center justify-between">
                        <label className="text-xs font-medium text-ink">{t.inbounds.awgS1Label}</label>
                        <Badge tone="neutral" className="font-mono">S1</Badge>
                      </div>
                      <UnitInput
                        unit="B"
                        type="number"
                        min={0}
                        max={1132}
                        value={awgS1}
                        onChange={(e) => setAwgS1(e.target.value)}
                      />
                      <p className="text-[11px] text-inkMuted">{t.inbounds.awgS1Desc}</p>
                    </div>

                    <div className="space-y-1 sm:col-span-2">
                      <div className="flex items-center justify-between">
                        <label className="text-xs font-medium text-ink">{t.inbounds.awgS2Label}</label>
                        <Badge tone="neutral" className="font-mono">S2</Badge>
                      </div>
                      <UnitInput
                        unit="B"
                        type="number"
                        min={0}
                        max={1188}
                        value={awgS2}
                        onChange={(e) => setAwgS2(e.target.value)}
                      />
                      <p className="text-[11px] text-inkMuted">{t.inbounds.awgS2Desc}</p>
                    </div>
                  </div>

                  <div className="space-y-2.5 rounded-lg border border-hairline bg-panel p-3.5">
                    <div>
                      <div className="text-xs font-semibold text-ink">{t.inbounds.awgHeadersTitle}</div>
                      <p className="text-[11px] text-inkMuted">{t.inbounds.awgHeadersDesc}</p>
                    </div>
                    <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
                      {(
                        [
                          ['H1', awgH1, setAwgH1],
                          ['H2', awgH2, setAwgH2],
                          ['H3', awgH3, setAwgH3],
                          ['H4', awgH4, setAwgH4],
                        ] as [string, string, React.Dispatch<React.SetStateAction<string>>][]
                      ).map(([label, val, setter]) => (
                        <div key={label}>
                          <label className="mb-1 block font-mono text-[11px] font-medium text-inkSecondary">
                            {label}
                          </label>
                          <UnitInput
                            unit="ID"
                            type="number"
                            min={5}
                            max={2147483647}
                            value={val}
                            onChange={(e) => setter(e.target.value)}
                          />
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              )}

              {awgErrors.length > 0 && (
                <div className="space-y-1 rounded-md border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-600 dark:text-rose-400">
                  {awgErrors.map((errMsg) => (
                    <div key={errMsg} className="flex items-center gap-2">
                      <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                      <span>{errMsg}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {effectiveTab === 'security' && isXrayProto && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold text-ink">{t.inbounds.security}</span>
                <SegmentedControl
                  value={security}
                  onChange={(v) => handleSecurityChange(v as SecurityMode)}
                  options={availableSecModes.map((m) => ({
                    value: m,
                    label: m === 'none' ? 'None' : m === 'tls' ? 'TLS' : 'REALITY',
                  }))}
                />
              </div>

              {security === 'reality' && canEnableReality(protocol, network) && (
                <div className="space-y-3.5 rounded-lg border border-hairline bg-panel p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-semibold text-ink">REALITY (XTLS)</span>
                      {probeSource && (
                        <Badge tone={probeSource === 'node' ? 'emerald' : 'neutral'} className="text-[10px]">
                          <Radio className="h-3 w-3" />
                          {probeSource === 'node'
                            ? `${t.inbounds.realityProbeSourceNode}${probeSourceNodeName ? `: ${probeSourceNodeName}` : ''}`
                            : t.inbounds.realityProbeSourceMaster}
                        </Badge>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Button
                        type="button"
                        size="sm"
                        variant="secondary"
                        disabled={probing}
                        onClick={() => {
                          setHasAutoScanned(true);
                          void runRealityProbe();
                        }}
                      >
                        {probing ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <Activity className="h-3.5 w-3.5" />
                        )}
                        {probing ? t.inbounds.realityScanning : t.inbounds.realityScanSni}
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant="secondary"
                        disabled={probing}
                        onClick={() => void handleAutoPickBestSni()}
                      >
                        <Sparkles className="h-3.5 w-3.5 text-emerald-500" />
                        {t.inbounds.realityAutoPickBest}
                      </Button>
                      <Button type="button" size="sm" variant="primary" onClick={() => runKeygen('reality')}>
                        <KeyRound className="h-3.5 w-3.5" />
                        {t.inbounds.realityGetCert}
                      </Button>
                    </div>
                  </div>

                  <div className="space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <label className="text-xs font-medium text-inkSecondary">
                        {t.inbounds.realityDest}
                      </label>
                      {currentTargetProbe && renderProbeBadges(currentTargetProbe)}
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <div className="min-w-[220px] flex-1">
                        <Combobox
                          value={realityDest}
                          onChange={setRealityDest}
                          onSelectOption={(val) => {
                            void applyRealitySniAutoFill(val);
                          }}
                          onOpenChange={(isOpen) => {
                            if (isOpen && !hasAutoScanned && !probing && probeResults.length === 0) {
                              setHasAutoScanned(true);
                              void runRealityProbe();
                            }
                          }}
                          options={realityTargetOptions}
                          placeholder="www.microsoft.com:443"
                          dir="ltr"
                        />
                      </div>
                      <Button
                        type="button"
                        size="sm"
                        variant="secondary"
                        disabled={probing || !realityDest.trim()}
                        onClick={async () => {
                          const targetVal = realityDest.trim();
                          if (!targetVal) return;
                          const results = await runRealityProbe([targetVal]);
                          if (results.length > 0 && results[0].reachable) {
                            await applyRealitySniAutoFill(results[0].target);
                          }
                        }}
                      >
                        {probing ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <Zap className="h-3.5 w-3.5" />
                        )}
                        {t.inbounds.realityTestCustom}
                      </Button>
                    </div>
                  </div>

                  <div className="grid gap-3.5 sm:grid-cols-2">
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">
                        {t.inbounds.realityClientSniHint}
                      </label>
                      <Input
                        dir="ltr"
                        className="font-mono text-xs"
                        value={realityClientSni}
                        onChange={(e) => setRealityClientSni(e.target.value)}
                        placeholder="www.microsoft.com"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">
                        {t.inbounds.fingerprint}
                      </label>
                      <Select
                        value={realityFp}
                        onChange={setRealityFp}
                        options={FINGERPRINT_OPTIONS}
                      />
                    </div>
                  </div>

                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.inbounds.realityServerNames}
                    </label>
                    <TagChips
                      values={realityServerNames}
                      onChange={setRealityServerNames}
                      placeholder="www.microsoft.com"
                    />
                  </div>

                  <div className="grid gap-3.5 sm:grid-cols-2">
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">
                        {t.inbounds.realityPriv}
                      </label>
                      <Input
                        dir="ltr"
                        className="font-mono text-xs"
                        value={realityPriv}
                        onChange={(e) => setRealityPriv(e.target.value)}
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">
                        {t.inbounds.realityPub}
                      </label>
                      <Input
                        dir="ltr"
                        className="font-mono text-xs"
                        value={realityPub}
                        onChange={(e) => setRealityPub(e.target.value)}
                      />
                    </div>
                  </div>

                  <div className="grid gap-3.5 sm:grid-cols-2">
                    <div>
                      <div className="mb-1 flex items-center justify-between">
                        <label className="text-xs font-medium text-inkSecondary">
                          {t.inbounds.realityShortIds}
                        </label>
                        <button
                          type="button"
                          onClick={() => {
                            const nextId = generateRandomShortId(4);
                            if (!realityShortIds.includes(nextId)) {
                              setRealityShortIds([...realityShortIds, nextId]);
                            }
                          }}
                          className="inline-flex items-center gap-1 text-[11px] font-medium text-emerald-600 hover:text-emerald-500 dark:text-emerald-400"
                        >
                          <Dice5 className="h-3 w-3" />
                          {t.inbounds.realityRandomShortId}
                        </button>
                      </div>
                      <TagChips
                        values={realityShortIds}
                        onChange={setRealityShortIds}
                        placeholder="aabbccdd"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary" title={t.inbounds.realitySpiderXHint}>
                        {t.inbounds.realitySpiderX}
                      </label>
                      <Input
                        dir="ltr"
                        className="font-mono"
                        value={realitySpiderX}
                        onChange={(e) => setRealitySpiderX(e.target.value)}
                        placeholder="/"
                      />
                      <p className="mt-1 text-[11px] text-inkMuted">{t.inbounds.realitySpiderXHint}</p>
                    </div>
                  </div>

                  <div className="grid gap-3.5 border-t border-hairline pt-3.5 sm:grid-cols-4">
                    <div className="flex items-end pb-1">
                      <Switch checked={realityShow} onChange={setRealityShow} label={t.inbounds.realityShow} />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">
                        {t.inbounds.realityXver}
                      </label>
                      <Select value={realityXver} onChange={setRealityXver} options={XVER_OPTIONS} />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">
                        {t.inbounds.realityMaxTimeDiff}
                      </label>
                      <UnitInput
                        unit="ms"
                        type="number"
                        min={0}
                        value={realityMaxTimeDiff}
                        onChange={(e) => setRealityMaxTimeDiff(e.target.value)}
                      />
                    </div>
                    <div className="grid grid-cols-2 gap-1.5">
                      <div>
                        <label className="mb-1 block text-[11px] font-medium text-inkSecondary">
                          {t.inbounds.realityMinClientVer}
                        </label>
                        <Input
                          dir="ltr"
                          className="font-mono text-xs"
                          value={realityMinClientVer}
                          onChange={(e) => setRealityMinClientVer(e.target.value)}
                          placeholder="1.8.0"
                        />
                      </div>
                      <div>
                        <label className="mb-1 block text-[11px] font-medium text-inkSecondary">
                          {t.inbounds.realityMaxClientVer}
                        </label>
                        <Input
                          dir="ltr"
                          className="font-mono text-xs"
                          value={realityMaxClientVer}
                          onChange={(e) => setRealityMaxClientVer(e.target.value)}
                          placeholder=""
                        />
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {security === 'tls' && canEnableTls(protocol, network) && (
                <div className="space-y-3.5 rounded-lg border border-hairline bg-panel p-4">
                  <div className="grid gap-3.5 sm:grid-cols-2">
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">
                        {t.inbounds.serverName}
                      </label>
                      <Input
                        dir="ltr"
                        className="font-mono"
                        value={tlsServerName}
                        onChange={(e) => setTlsServerName(e.target.value)}
                        placeholder="vpn.example.com"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">
                        {t.inbounds.fingerprint}
                      </label>
                      <Select
                        value={tlsFingerprint}
                        onChange={setTlsFingerprint}
                        options={FINGERPRINT_OPTIONS}
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">
                        {t.inbounds.alpn}
                      </label>
                      <MultiSelect values={tlsAlpn} onChange={setTlsAlpn} options={ALPN_OPTIONS} />
                    </div>
                    <div className="grid grid-cols-2 gap-2">
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">
                          {t.inbounds.minTlsVersion}
                        </label>
                        <Select
                          value={tlsMinVer}
                          onChange={setTlsMinVer}
                          options={[
                            { value: '1.2', label: 'TLS 1.2' },
                            { value: '1.3', label: 'TLS 1.3' },
                          ]}
                        />
                      </div>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">
                          {t.inbounds.maxTlsVersion}
                        </label>
                        <Select
                          value={tlsMaxVer}
                          onChange={setTlsMaxVer}
                          options={[
                            { value: '1.2', label: 'TLS 1.2' },
                            { value: '1.3', label: 'TLS 1.3' },
                          ]}
                        />
                      </div>
                    </div>
                  </div>

                  <div className="space-y-3 border-t border-hairline pt-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs font-medium text-inkSecondary">{t.inbounds.certMode}</span>
                      <SegmentedControl
                        value={tlsCertMode}
                        onChange={(v) => setTlsCertMode(v as 'panel' | 'file' | 'inline')}
                        options={[
                          { value: 'panel', label: t.inbounds.certModePanel },
                          { value: 'file', label: t.inbounds.certModeFile },
                          { value: 'inline', label: t.inbounds.certModeInline },
                        ]}
                      />
                    </div>

                    {tlsCertMode === 'file' && (
                      <div className="grid gap-3 sm:grid-cols-2">
                        <div>
                          <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.certFile}</label>
                          <Input dir="ltr" className="font-mono text-xs" value={tlsCertFile} onChange={(e) => setTlsCertFile(e.target.value)} placeholder="/etc/ssl/fullchain.pem" />
                        </div>
                        <div>
                          <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.keyFile}</label>
                          <Input dir="ltr" className="font-mono text-xs" value={tlsKeyFile} onChange={(e) => setTlsKeyFile(e.target.value)} placeholder="/etc/ssl/privkey.pem" />
                        </div>
                      </div>
                    )}

                    {tlsCertMode === 'inline' && (
                      <div className="grid gap-3 sm:grid-cols-2">
                        <div>
                          <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.certInline}</label>
                          <textarea
                            dir="ltr"
                            rows={3}
                            value={tlsCertInline}
                            onChange={(e) => setTlsCertInline(e.target.value)}
                            className="w-full rounded-md border border-hairline bg-subtle p-2 font-mono text-[11px] text-ink focus:border-accent focus:outline-none"
                          />
                        </div>
                        <div>
                          <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.keyInline}</label>
                          <textarea
                            dir="ltr"
                            rows={3}
                            value={tlsKeyInline}
                            onChange={(e) => setTlsKeyInline(e.target.value)}
                            className="w-full rounded-md border border-hairline bg-subtle p-2 font-mono text-[11px] text-ink focus:border-accent focus:outline-none"
                          />
                        </div>
                      </div>
                    )}
                  </div>

                  <div className="grid gap-3.5 border-t border-hairline pt-3 sm:grid-cols-3">
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.inbounds.ocspStapling}</label>
                      <UnitInput
                        unit="sec"
                        type="number"
                        min={0}
                        value={tlsOcsp}
                        onChange={(e) => setTlsOcsp(e.target.value)}
                      />
                    </div>
                    <div className="flex items-end pb-1">
                      <Switch checked={tlsRejectSni} onChange={setTlsRejectSni} label={t.inbounds.rejectUnknownSni} />
                    </div>
                    <div className="flex items-end pb-1">
                      <Switch checked={tlsAllowInsecure} onChange={setTlsAllowInsecure} label={t.inbounds.allowInsecure} />
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {effectiveTab === 'advanced' && isXrayProto && (
            <div className="space-y-4">
              <div className="space-y-3 rounded-lg border border-hairline bg-panel p-4">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-ink">Sniffing</span>
                  <Switch checked={sniffEnabled} onChange={setSniffEnabled} label={t.inbounds.sniffingEnabled} />
                </div>
                {sniffEnabled && (
                  <div className="space-y-3 border-t border-hairline pt-3">
                    <div>
                      <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                        {t.inbounds.sniffingDest}
                      </label>
                      <MultiSelect
                        values={sniffDest}
                        onChange={setSniffDest}
                        options={SNIFFING_DEST_OPTIONS}
                      />
                    </div>
                    <div className="flex flex-wrap gap-5">
                      <Switch
                        checked={sniffMetadataOnly}
                        onChange={setSniffMetadataOnly}
                        label={t.inbounds.sniffingMetadataOnly}
                      />
                      <Switch
                        checked={sniffRouteOnly}
                        onChange={setSniffRouteOnly}
                        label={t.inbounds.sniffingRouteOnly}
                      />
                    </div>
                  </div>
                )}
              </div>

              <Accordion title={t.inbounds.secAdvanced} badge="Sockopt" defaultOpen={false}>
                <div className="grid gap-3.5 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.inbounds.tproxyMode}
                    </label>
                    <Select
                      value={tproxyMode}
                      onChange={setTproxyMode}
                      options={[
                        { value: 'off', label: 'off' },
                        { value: 'redirect', label: 'redirect' },
                        { value: 'tproxy', label: 'tproxy' },
                      ]}
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.inbounds.tcpCongestion}
                    </label>
                    <Select
                      value={tcpCongestion}
                      onChange={setTcpCongestion}
                      options={[
                        { value: 'default', label: 'default' },
                        { value: 'bbr', label: 'bbr' },
                        { value: 'cubic', label: 'cubic' },
                        { value: 'reno', label: 'reno' },
                      ]}
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">Mark</label>
                    <Input
                      type="number"
                      min={0}
                      className="font-mono"
                      value={sockoptMark}
                      onChange={(e) => setSockoptMark(e.target.value)}
                    />
                  </div>
                  <div className="flex items-end pb-1">
                    <Switch checked={tcpFastOpen} onChange={setTcpFastOpen} label={t.inbounds.tcpFastOpen} />
                  </div>
                </div>
              </Accordion>
            </div>
          )}
        </form>
      </Modal>
      <AutoConfigModal open={autoConfigOpen} onClose={() => setAutoConfigOpen(false)} />
    </div>
  );
}
