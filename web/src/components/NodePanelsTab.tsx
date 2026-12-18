import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import QRCode from 'qrcode';
import {
  AlertTriangle,
  Check,
  Copy,
  Globe,
  KeyRound,
  Layers,
  Pencil,
  PlugZap,
  Plus,
  Power,
  QrCode,
  RefreshCw,
  RotateCcw,
  Server,
  Shield,
  Trash2,
  Users,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { copyToClipboard } from '../lib/clipboard';
import { useI18n } from '../i18n/I18nContext';
import { formatBytes, gbToBytes } from '../lib/utils';
import type {
  FederationPermissionLevel,
  NodePanel,
  NodePanelAuthMode,
  NodePanelProbeSnapshot,
  NodePanelTLSMode,
  NodePanelType,
  ThreeXUIAPIGeneration,
  UnifiedRemoteClient,
} from '../types';
import { Badge, Button, Card, Input, Modal, UnitInput } from './ui/Primitives';
import { Select, type SelectOption } from './ui/Select';
import { SegmentedControl, Switch } from './ui/Controls';
import { DateDurationPicker } from './ui/DateDurationPicker';

interface NodePanelsTabProps {
  openCreateSignal?: number;
}

export function NodePanelsTab({ openCreateSignal = 0 }: NodePanelsTabProps) {
  const { t } = useI18n();
  const queryClient = useQueryClient();

  const meQuery = useQuery({ queryKey: ['me'], queryFn: api.me });
  const isSuperAdmin = meQuery.data?.admin?.role === 'super_admin';

  const panelsQuery = useQuery({
    queryKey: ['node-panels'],
    queryFn: api.listNodePanels,
    refetchInterval: 15000,
  });

  const fedKeysQuery = useQuery({
    queryKey: ['federation-keys'],
    queryFn: api.listFederationKeys,
    enabled: isSuperAdmin,
  });

  const nodesQuery = useQuery({
    queryKey: ['nodes'],
    queryFn: api.listNodes,
    enabled: isSuperAdmin,
  });

  const [panelModalOpen, setPanelModalOpen] = useState(false);
  const [editingPanel, setEditingPanel] = useState<NodePanel | null>(null);
  const [pType, setPType] = useState<NodePanelType>('3xui');
  const [pName, setPName] = useState('');
  const [pBaseUrl, setPBaseUrl] = useState('');
  const [pBasePath, setPBasePath] = useState('');
  const [pPublicHost, setPPublicHost] = useState('');
  const [pAuthMode, setPAuthMode] = useState<NodePanelAuthMode>('bearer_token');
  const [pToken, setPToken] = useState('');
  const [pUsername, setPUsername] = useState('');
  const [pPassword, setPPassword] = useState('');
  const [pTotpSecret, setPTotpSecret] = useState('');
  const [pTlsMode, setPTlsMode] = useState<NodePanelTLSMode>('verify');
  const [pPinnedSha256, setPPinnedSha256] = useState('');
  const [pPermLevel, setPPermLevel] = useState<FederationPermissionLevel>('client_management');
  const [pApiGen, setPApiGen] = useState<ThreeXUIAPIGeneration>('auto');
  const [pEnabled, setPEnabled] = useState(true);
  const [pError, setPError] = useState('');
  const [draftTestResult, setDraftTestResult] = useState<{ ok: boolean; snapshot: NodePanelProbeSnapshot } | null>(null);

  const [fedModalOpen, setFedModalOpen] = useState(false);
  const [fkName, setFkName] = useState('');
  const [fkPerm, setFkPerm] = useState<FederationPermissionLevel>('read_only');
  const [fkNodeIds, setFkNodeIds] = useState<number[]>([]);
  const [fkExpiryDate, setFkExpiryDate] = useState('');
  const [fkRawToken, setFkRawToken] = useState('');
  const [fkError, setFkError] = useState('');
  const [copiedKey, setCopiedKey] = useState('');

  const [explorerPanel, setExplorerPanel] = useState<NodePanel | null>(null);
  const [explorerTab, setExplorerTab] = useState<'inbounds' | 'clients'>('inbounds');
  const [addRemoteClientOpen, setAddRemoteClientOpen] = useState(false);
  const [rcInboundId, setRcInboundId] = useState('');
  const [rcEmail, setRcEmail] = useState('');
  const [rcTrafficGb, setRcTrafficGb] = useState('0');
  const [rcLimitIp, setRcLimitIp] = useState('0');
  const [rcFlow, setRcFlow] = useState('');
  const [rcLocalClientId, setRcLocalClientId] = useState('');
  const [rcError, setRcError] = useState('');

  const [remoteExportModal, setRemoteExportModal] = useState<{
    email: string;
    links: string[];
    qrUrl: string;
  } | null>(null);

  const remoteInboundsQuery = useQuery({
    queryKey: ['remote-inbounds', explorerPanel?.id],
    queryFn: () => api.listRemoteInbounds(explorerPanel!.id),
    enabled: Boolean(explorerPanel),
  });

  const remoteClientsQuery = useQuery({
    queryKey: ['remote-clients', explorerPanel?.id],
    queryFn: () => api.listRemoteClients(explorerPanel!.id),
    enabled: Boolean(explorerPanel),
  });

  const localClientsQuery = useQuery({
    queryKey: ['clients-for-link'],
    queryFn: () => api.listClients(),
    enabled: Boolean(explorerPanel) && addRemoteClientOpen,
  });

  const openCreatePanelModal = () => {
    setEditingPanel(null);
    setPType('3xui');
    setPName('');
    setPBaseUrl('');
    setPBasePath('');
    setPPublicHost('');
    setPAuthMode('bearer_token');
    setPToken('');
    setPUsername('');
    setPPassword('');
    setPTotpSecret('');
    setPTlsMode('verify');
    setPPinnedSha256('');
    setPPermLevel('client_management');
    setPApiGen('auto');
    setPEnabled(true);
    setPError('');
    setDraftTestResult(null);
    setPanelModalOpen(true);
  };

  useEffect(() => {
    if (openCreateSignal > 0) {
      openCreatePanelModal();
    }
  }, [openCreateSignal]);

  const openEditPanelModal = (panel: NodePanel) => {
    setEditingPanel(panel);
    setPType(panel.panel_type);
    setPName(panel.name);
    setPBaseUrl(panel.base_url);
    setPBasePath(panel.base_path);
    setPPublicHost(panel.public_host);
    setPAuthMode(panel.auth_mode);
    setPToken('');
    setPUsername('');
    setPPassword('');
    setPTotpSecret('');
    setPTlsMode(panel.tls_mode);
    setPPinnedSha256(panel.pinned_sha256);
    setPPermLevel(panel.permission_level);
    setPApiGen(panel.api_generation);
    setPEnabled(panel.enabled);
    setPError('');
    setDraftTestResult(null);
    setPanelModalOpen(true);
  };

  const savePanelMutation = useMutation({
    mutationFn: async () => {
      const payload = {
        name: pName.trim(),
        panel_type: pType,
        base_url: pBaseUrl.trim(),
        base_path: pType === '3xui' ? pBasePath.trim() : '',
        public_host: pType === '3xui' ? pPublicHost.trim() : '',
        auth_mode: pType === 'mixgate' ? ('federation_key' as NodePanelAuthMode) : pAuthMode,
        token: pToken.trim() || undefined,
        username: pUsername.trim() || undefined,
        password: pPassword || undefined,
        totp_secret: pTotpSecret.trim() || undefined,
        tls_mode: pTlsMode,
        pinned_sha256: pTlsMode === 'pin' ? pPinnedSha256.trim() : '',
        permission_level: pPermLevel,
        api_generation: pType === '3xui' ? pApiGen : ('auto' as ThreeXUIAPIGeneration),
        enabled: pEnabled,
      };
      if (editingPanel) {
        return api.updateNodePanel(editingPanel.id, payload);
      }
      return api.createNodePanel(payload);
    },
    onSuccess: () => {
      setPanelModalOpen(false);
      queryClient.invalidateQueries({ queryKey: ['node-panels'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    },
    onError: (err) => setPError(err instanceof ApiError ? err.message : 'Failed to save node panel'),
  });

  const testDraftMutation = useMutation({
    mutationFn: () =>
      api.testNodePanelDraft({
        panel_type: pType,
        base_url: pBaseUrl.trim(),
        base_path: pType === '3xui' ? pBasePath.trim() : '',
        public_host: pType === '3xui' ? pPublicHost.trim() : '',
        auth_mode: pType === 'mixgate' ? 'federation_key' : pAuthMode,
        token: pToken.trim() || undefined,
        username: pUsername.trim() || undefined,
        password: pPassword || undefined,
        totp_secret: pTotpSecret.trim() || undefined,
        tls_mode: pTlsMode,
        pinned_sha256: pTlsMode === 'pin' ? pPinnedSha256.trim() : '',
        permission_level: pPermLevel,
        api_generation: pType === '3xui' ? pApiGen : 'auto',
      }),
    onSuccess: (res) => {
      setDraftTestResult(res);
      setPError('');
    },
    onError: (err) => {
      setDraftTestResult(null);
      setPError(err instanceof ApiError ? err.message : 'Connection test failed');
    },
  });

  const testPanelMutation = useMutation({
    mutationFn: api.testNodePanel,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['node-panels'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    },
  });

  const deletePanelMutation = useMutation({
    mutationFn: api.deleteNodePanel,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['node-panels'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    },
  });

  const createFedKeyMutation = useMutation({
    mutationFn: () =>
      api.createFederationKey({
        name: fkName.trim(),
        permission_level: fkPerm,
        allowed_node_ids: fkNodeIds,
        expires_at: fkExpiryDate ? new Date(`${fkExpiryDate}T23:59:59Z`).toISOString() : undefined,
        enabled: true,
      }),
    onSuccess: (res) => {
      setFkRawToken(res.raw_token);
      setFkError('');
      queryClient.invalidateQueries({ queryKey: ['federation-keys'] });
    },
    onError: (err) => setFkError(err instanceof ApiError ? err.message : 'Failed to create federation key'),
  });

  const toggleFedKeyMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: number; enabled: boolean }) =>
      api.updateFederationKey(id, { enabled }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['federation-keys'] }),
  });

  const deleteFedKeyMutation = useMutation({
    mutationFn: api.deleteFederationKey,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['federation-keys'] }),
  });

  const createRemoteClientMutation = useMutation({
    mutationFn: () =>
      api.createRemoteClient(explorerPanel!.id, {
        inbound_id: rcInboundId,
        email: rcEmail.trim(),
        traffic_limit_bytes: Number(rcTrafficGb) > 0 ? gbToBytes(Number(rcTrafficGb)) : 0,
        limit_ip: Number(rcLimitIp) || 0,
        flow: rcFlow.trim() || undefined,
        enabled: true,
        link_to_local_client_id: rcLocalClientId ? Number(rcLocalClientId) : undefined,
      }),
    onSuccess: () => {
      setAddRemoteClientOpen(false);
      setRcEmail('');
      setRcTrafficGb('0');
      setRcLimitIp('0');
      setRcFlow('');
      setRcLocalClientId('');
      setRcError('');
      queryClient.invalidateQueries({ queryKey: ['remote-clients', explorerPanel?.id] });
      queryClient.invalidateQueries({ queryKey: ['remote-inbounds', explorerPanel?.id] });
    },
    onError: (err) => setRcError(err instanceof ApiError ? err.message : 'Failed to create remote client'),
  });

  const toggleRemoteClientMutation = useMutation({
    mutationFn: (c: UnifiedRemoteClient) =>
      api.toggleRemoteClient(explorerPanel!.id, c.client_key, c.inbound_id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['remote-clients', explorerPanel?.id] }),
  });

  const resetRemoteTrafficMutation = useMutation({
    mutationFn: (c: UnifiedRemoteClient) =>
      api.resetRemoteClientTraffic(explorerPanel!.id, c.client_key, c.inbound_id, c.email),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['remote-clients', explorerPanel?.id] }),
  });

  const deleteRemoteClientMutation = useMutation({
    mutationFn: (c: UnifiedRemoteClient) =>
      api.deleteRemoteClient(explorerPanel!.id, c.client_key, c.inbound_id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['remote-clients', explorerPanel?.id] });
      queryClient.invalidateQueries({ queryKey: ['remote-inbounds', explorerPanel?.id] });
    },
  });

  const handleExportRemoteClient = async (c: UnifiedRemoteClient) => {
    if (!explorerPanel) return;
    try {
      const res = await api.exportRemoteClient(explorerPanel.id, c.client_key, c.inbound_id, c.email);
      const links = res.share_links?.length ? res.share_links : res.primary_uri ? [res.primary_uri] : [];
      const payload = res.qr_payload || links[0] || '';
      const qrUrl = payload ? await QRCode.toDataURL(payload, { width: 220, margin: 1 }) : '';
      setRemoteExportModal({ email: c.email, links, qrUrl });
    } catch {
    }
  };

  const handleCopy = async (key: string, text: string) => {
    const ok = await copyToClipboard(text);
    if (ok) {
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(''), 2000);
    }
  };

  const panels = panelsQuery.data?.panels ?? [];
  const fedKeys = fedKeysQuery.data?.keys ?? [];
  const allNodes = nodesQuery.data?.nodes ?? [];
  const remoteInbounds = remoteInboundsQuery.data?.inbounds ?? [];
  const remoteClients = remoteClientsQuery.data?.clients ?? [];
  const localClients = localClientsQuery.data?.clients ?? [];

  const permOptions: SelectOption[] = useMemo(
    () => [
      { value: 'read_only', label: t.nodes.permReadOnly },
      { value: 'client_management', label: t.nodes.permClientMgmt },
      { value: 'full_control', label: t.nodes.permFullControl },
    ],
    [t],
  );

  const tlsOptions: SelectOption[] = useMemo(
    () => [
      { value: 'verify', label: t.nodes.tlsVerify },
      { value: 'pin', label: t.nodes.tlsPin },
      { value: 'skip', label: t.nodes.tlsSkip },
    ],
    [t],
  );

  const authOptions: SelectOption[] = useMemo(
    () => [
      { value: 'bearer_token', label: t.nodes.authBearer },
      { value: 'cookie_login', label: t.nodes.authCookie },
    ],
    [t],
  );

  const genOptions: SelectOption[] = useMemo(
    () => [
      { value: 'auto', label: t.nodes.genAuto },
      { value: 'v3_modern', label: t.nodes.genV3 },
      { value: 'v2_legacy', label: t.nodes.genV2 },
    ],
    [t],
  );

  const remoteInboundOptions: SelectOption[] = useMemo(
    () =>
      remoteInbounds.map((inb) => ({
        value: inb.id,
        label: `${inb.remark || inb.tag} (${inb.protocol.toUpperCase()} :${inb.port})`,
      })),
    [remoteInbounds],
  );

  const localClientOptions: SelectOption[] = useMemo(
    () => [
      { value: '', label: t.nodes.noLocalLink },
      ...localClients.map((c) => ({
        value: String(c.id),
        label: `${c.email_or_name} (${c.inbound_tag ?? c.inbound_protocol ?? ''})`,
      })),
    ],
    [localClients, t],
  );

  const permBadge = (level: FederationPermissionLevel) => {
    if (level === 'full_control') return <Badge tone="emerald">{t.nodes.permFullControl}</Badge>;
    if (level === 'client_management') return <Badge tone="amber">{t.nodes.permClientMgmt}</Badge>;
    return <Badge tone="neutral">{t.nodes.permReadOnly}</Badge>;
  };

  const panelStatusBadge = (status: string) => {
    if (status === 'online') return <Badge tone="emerald">{t.online}</Badge>;
    if (status === 'auth_error') return <Badge tone="amber">{t.info.authError}</Badge>;
    return <Badge tone="rose">{t.offline}</Badge>;
  };

  return (
    <div className="space-y-6">
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-ink">{t.nodes.connectedPanels}</h2>
          <Button size="sm" onClick={openCreatePanelModal}>
            <Plus className="h-3.5 w-3.5" />
            {t.nodes.addNodePanel}
          </Button>
        </div>

        {panels.length === 0 ? (
          <Card className="p-8 text-center text-xs text-inkMuted">{t.nodes.noNodePanels}</Card>
        ) : (
          <div className="grid gap-3.5 md:grid-cols-2">
            {panels.map((panel) => {
              const is3xui = panel.panel_type === '3xui';
              return (
                <Card key={panel.id} className="p-4">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <div
                        className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-md border ${
                          is3xui
                            ? 'border-teal-500/30 bg-teal-500/10 text-teal-600 dark:text-teal-400'
                            : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                        }`}
                      >
                        {is3xui ? <Globe className="h-4 w-4" /> : <Server className="h-4 w-4" />}
                      </div>
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="truncate text-sm font-semibold text-ink">{panel.name}</span>
                          <Badge tone={is3xui ? 'amber' : 'emerald'}>
                            {is3xui
                              ? `3x-ui${panel.api_generation === 'v3_modern' ? ' v3' : panel.api_generation === 'v2_legacy' ? ' v2' : ''}`
                              : 'MixGate'}
                          </Badge>
                          {permBadge(panel.permission_level)}
                        </div>
                        <div dir="ltr" className="truncate font-mono text-xs text-inkMuted">
                          {panel.base_url}
                          {panel.base_path}
                        </div>
                      </div>
                    </div>
                    {panelStatusBadge(panel.status)}
                  </div>

                  <div className="mt-3.5 grid grid-cols-4 gap-2 rounded-md border border-hairline bg-subtle p-2.5 text-xs">
                    <div>
                      <div className="text-inkMuted">{t.info.cpu}</div>
                      <div dir="ltr" className="font-mono font-semibold text-ink">
                        {Math.round(panel.cpu_usage)}%
                      </div>
                    </div>
                    <div>
                      <div className="text-inkMuted">{t.info.ram}</div>
                      <div dir="ltr" className="font-mono font-semibold text-ink">
                        {Math.round(panel.ram_usage)}%
                      </div>
                    </div>
                    <div>
                      <div className="text-inkMuted">{t.nodes.onlineClients}</div>
                      <div dir="ltr" className="font-mono font-semibold text-emerald-600 dark:text-emerald-400">
                        {panel.online_clients}
                      </div>
                    </div>
                    <div>
                      <div className="text-inkMuted">{t.nodes.inboundsCount}</div>
                      <div dir="ltr" className="font-mono font-semibold text-ink">
                        {panel.inbound_count}
                      </div>
                    </div>
                  </div>

                  {panel.last_error && (
                    <div className="mt-2.5 flex items-start gap-2 rounded-md border border-rose-500/25 bg-rose-500/10 px-2.5 py-1.5 text-[11px] text-rose-600 dark:text-rose-400">
                      <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                      <span dir="ltr" className="break-all font-mono">
                        {panel.last_error}
                      </span>
                    </div>
                  )}

                  <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-[11px] text-inkMuted">
                    <span>
                      {t.nodes.version}:{' '}
                      <code dir="ltr" className="font-mono text-inkSecondary">
                        {panel.detected_version || '-'}
                      </code>
                    </span>
                    <span>
                      {t.info.lastSeen}:{' '}
                      <code dir="ltr" className="font-mono text-inkSecondary">
                        {panel.last_seen ? new Date(panel.last_seen).toLocaleTimeString() : t.info.never}
                      </code>
                    </span>
                  </div>

                  <div className="mt-3 flex flex-wrap items-center justify-end gap-1.5 border-t border-hairline pt-3">
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={testPanelMutation.isPending}
                      onClick={() => testPanelMutation.mutate(panel.id)}
                    >
                      <PlugZap className="h-3.5 w-3.5" />
                      {t.nodes.testConnection}
                    </Button>
                    <Button
                      size="sm"
                      variant="primary"
                      onClick={() => {
                        setExplorerPanel(panel);
                        setExplorerTab('inbounds');
                        setAddRemoteClientOpen(false);
                      }}
                    >
                      <Layers className="h-3.5 w-3.5" />
                      {t.nodes.exploreManage}
                    </Button>
                    <Button size="sm" variant="secondary" onClick={() => openEditPanelModal(panel)}>
                      <Pencil className="h-3.5 w-3.5" />
                    </Button>
                    <Button
                      size="sm"
                      variant="danger"
                      onClick={() => {
                        if (window.confirm(`${t.nodes.deletePanelConfirm} "${panel.name}"?`)) {
                          deletePanelMutation.mutate(panel.id);
                        }
                      }}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </Card>
              );
            })}
          </div>
        )}
      </div>

      {isSuperAdmin && (
        <div className="space-y-3 border-t border-hairline pt-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-emerald-500" />
              <h2 className="text-sm font-semibold text-ink">{t.nodes.incomingFedKeys}</h2>
            </div>
            <Button
              size="sm"
              variant="secondary"
              onClick={() => {
                setFkName('');
                setFkPerm('read_only');
                setFkNodeIds([]);
                setFkExpiryDate('');
                setFkRawToken('');
                setFkError('');
                setFedModalOpen(true);
              }}
            >
              <Plus className="h-3.5 w-3.5" />
              {t.nodes.generateFedKey}
            </Button>
          </div>

          {fedKeys.length === 0 ? (
            <Card className="p-6 text-center text-xs text-inkMuted">{t.nodes.noFedKeys}</Card>
          ) : (
            <Card className="overflow-x-auto">
              <table className="w-full text-start text-xs">
                <thead>
                  <tr className="border-b border-hairline bg-subtle text-inkMuted">
                    <th className="px-3.5 py-2.5 text-start font-medium">{t.nodes.fedKeyName}</th>
                    <th className="px-3.5 py-2.5 text-start font-medium">{t.nodes.fedKeyPrefix}</th>
                    <th className="px-3.5 py-2.5 text-start font-medium">{t.nodes.permissionLevel}</th>
                    <th className="px-3.5 py-2.5 text-start font-medium">{t.nodes.fedKeyScope}</th>
                    <th className="px-3.5 py-2.5 text-start font-medium">{t.nodes.fedKeyLastUsed}</th>
                    <th className="px-3.5 py-2.5 text-start font-medium">{t.nodes.fedKeyExpiry}</th>
                    <th className="px-3.5 py-2.5 text-end font-medium">{t.actions}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-hairline">
                  {fedKeys.map((fk) => (
                    <tr key={fk.id} className="hover:bg-subtle/50">
                      <td className="px-3.5 py-2.5 font-medium text-ink">{fk.name}</td>
                      <td dir="ltr" className="px-3.5 py-2.5 font-mono text-emerald-600 dark:text-emerald-400">
                        {fk.key_prefix}...
                      </td>
                      <td className="px-3.5 py-2.5">{permBadge(fk.permission_level)}</td>
                      <td className="px-3.5 py-2.5 text-inkSecondary">
                        {fk.allowed_node_ids.length === 0
                          ? t.nodes.fedKeyAllNodes
                          : `${fk.allowed_node_ids.length} nodes`}
                      </td>
                      <td dir="ltr" className="px-3.5 py-2.5 font-mono text-inkMuted">
                        {fk.last_used_at ? new Date(fk.last_used_at).toLocaleString() : t.info.never}
                      </td>
                      <td dir="ltr" className="px-3.5 py-2.5 font-mono text-inkMuted">
                        {fk.expires_at ? new Date(fk.expires_at).toLocaleDateString() : t.nodes.fedKeyNeverExpires}
                      </td>
                      <td className="px-3.5 py-2.5">
                        <div className="flex items-center justify-end gap-2">
                          <Switch
                            checked={fk.enabled}
                            onChange={(next) => toggleFedKeyMutation.mutate({ id: fk.id, enabled: next })}
                          />
                          <Button
                            size="sm"
                            variant="danger"
                            onClick={() => {
                              if (window.confirm(`${t.nodes.revokeFedKeyConfirm} "${fk.name}"?`)) {
                                deleteFedKeyMutation.mutate(fk.id);
                              }
                            }}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>
          )}
        </div>
      )}

      <Modal
        open={panelModalOpen}
        size="lg"
        title={editingPanel ? t.nodes.editNodePanel : t.nodes.addNodePanel}
        onClose={() => setPanelModalOpen(false)}
        footer={
          <div className="flex w-full flex-wrap items-center justify-between gap-2">
            <Button
              type="button"
              size="sm"
              variant="secondary"
              disabled={!pBaseUrl.trim() || testDraftMutation.isPending}
              onClick={() => testDraftMutation.mutate()}
            >
              <PlugZap className="h-3.5 w-3.5" />
              {testDraftMutation.isPending ? t.nodes.testing : t.nodes.testConnection}
            </Button>
            <div className="flex items-center gap-2">
              <Button type="button" size="sm" variant="secondary" onClick={() => setPanelModalOpen(false)}>
                {t.cancel}
              </Button>
              <Button
                type="button"
                size="sm"
                disabled={!pName.trim() || !pBaseUrl.trim() || savePanelMutation.isPending}
                onClick={() => savePanelMutation.mutate()}
              >
                {editingPanel ? t.saveChanges : t.create}
              </Button>
            </div>
          </div>
        }
      >
        <div className="space-y-4">
          <SegmentedControl
            value={pType}
            onChange={(v) => {
              const next = v as NodePanelType;
              setPType(next);
              setDraftTestResult(null);
              if (next === 'mixgate') {
                setPAuthMode('federation_key');
              } else if (pAuthMode === 'federation_key') {
                setPAuthMode('bearer_token');
              }
            }}
            options={[
              { value: '3xui', label: t.nodes.panelType3xui },
              { value: 'mixgate', label: t.nodes.panelTypeMixGate },
            ]}
          />

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.nodes.panelName}</label>
              <Input
                value={pName}
                onChange={(e) => setPName(e.target.value)}
                placeholder={t.nodes.panelNamePlaceholder}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.nodes.baseUrl}</label>
              <Input
                dir="ltr"
                value={pBaseUrl}
                onChange={(e) => setPBaseUrl(e.target.value)}
                placeholder={t.nodes.baseUrlPlaceholder}
              />
            </div>
          </div>

          {pType === '3xui' && (
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.nodes.basePath}</label>
                <Input
                  dir="ltr"
                  value={pBasePath}
                  onChange={(e) => setPBasePath(e.target.value)}
                  placeholder={t.nodes.basePathPlaceholder}
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.nodes.publicHost}</label>
                <Input
                  dir="ltr"
                  value={pPublicHost}
                  onChange={(e) => setPPublicHost(e.target.value)}
                  placeholder="vpn.example.com"
                />
                <p className="mt-1 text-[11px] text-inkMuted">{t.nodes.publicHostHint}</p>
              </div>
            </div>
          )}

          {pType === 'mixgate' ? (
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.nodes.federationKeyLabel}
              </label>
              <Input
                dir="ltr"
                type="password"
                value={pToken}
                onChange={(e) => setPToken(e.target.value)}
                placeholder={editingPanel ? '•••••••• (leave blank to keep existing)' : 'mgfed_...'}
              />
            </div>
          ) : (
            <div className="space-y-3">
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.nodes.authMode}</label>
                  <Select
                    value={pAuthMode}
                    onChange={(v) => setPAuthMode(v as NodePanelAuthMode)}
                    options={authOptions}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.nodes.apiGeneration}
                  </label>
                  <Select
                    value={pApiGen}
                    onChange={(v) => setPApiGen(v as ThreeXUIAPIGeneration)}
                    options={genOptions}
                  />
                </div>
              </div>

              {pAuthMode === 'bearer_token' ? (
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.nodes.bearerTokenLabel}
                  </label>
                  <Input
                    dir="ltr"
                    type="password"
                    value={pToken}
                    onChange={(e) => setPToken(e.target.value)}
                    placeholder={editingPanel ? '•••••••• (leave blank to keep existing)' : 'Bearer token'}
                  />
                </div>
              ) : (
                <div className="grid gap-3 sm:grid-cols-3">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.login.username}</label>
                    <Input
                      dir="ltr"
                      value={pUsername}
                      onChange={(e) => setPUsername(e.target.value)}
                      placeholder="admin"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.login.password}</label>
                    <Input
                      dir="ltr"
                      type="password"
                      value={pPassword}
                      onChange={(e) => setPPassword(e.target.value)}
                      placeholder={editingPanel ? '••••••••' : 'password'}
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.nodes.totpSecretLabel}
                    </label>
                    <Input
                      dir="ltr"
                      value={pTotpSecret}
                      onChange={(e) => setPTotpSecret(e.target.value)}
                      placeholder="JBSWY3DPEHPK3PXP"
                    />
                  </div>
                </div>
              )}
            </div>
          )}

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.nodes.permissionLevel}
              </label>
              <Select
                value={pPermLevel}
                onChange={(v) => setPPermLevel(v as FederationPermissionLevel)}
                options={permOptions}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.nodes.tlsMode}</label>
              <Select
                value={pTlsMode}
                onChange={(v) => setPTlsMode(v as NodePanelTLSMode)}
                options={tlsOptions}
              />
            </div>
          </div>

          {pTlsMode === 'pin' && (
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.nodes.pinnedSha256}
              </label>
              <Input
                dir="ltr"
                className="font-mono text-xs"
                value={pPinnedSha256}
                onChange={(e) => setPPinnedSha256(e.target.value)}
                placeholder="64-char SHA-256 hex digest"
              />
            </div>
          )}

          <Switch checked={pEnabled} onChange={setPEnabled} label={t.enabled} />

          {draftTestResult && (
            <div
              className={`rounded-md border px-3 py-2.5 text-xs ${
                draftTestResult.ok
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                  : 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400'
              }`}
            >
              <div className="font-semibold">
                {draftTestResult.ok ? t.nodes.testSuccess : t.nodes.testFailed}
              </div>
              <div dir="ltr" className="mt-1 font-mono text-[11px]">
                status={draftTestResult.snapshot.status}
                {draftTestResult.snapshot.detected_version
                  ? ` · version=${draftTestResult.snapshot.detected_version}`
                  : ''}
                {draftTestResult.snapshot.api_generation
                  ? ` · gen=${draftTestResult.snapshot.api_generation}`
                  : ''}
                {draftTestResult.ok
                  ? ` · inbounds=${draftTestResult.snapshot.inbound_count} · online=${draftTestResult.snapshot.online_clients}`
                  : ''}
                {draftTestResult.snapshot.last_error ? ` · ${draftTestResult.snapshot.last_error}` : ''}
              </div>
            </div>
          )}

          {pError && (
            <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-400">
              {pError}
            </div>
          )}
        </div>
      </Modal>

      <Modal
        open={fedModalOpen}
        size="md"
        title={t.nodes.generateFedKey}
        onClose={() => setFedModalOpen(false)}
        footer={
          <div className="flex justify-end gap-2">
            <Button size="sm" variant="secondary" onClick={() => setFedModalOpen(false)}>
              {fkRawToken ? t.close : t.cancel}
            </Button>
            {!fkRawToken && (
              <Button
                size="sm"
                disabled={!fkName.trim() || createFedKeyMutation.isPending}
                onClick={() => createFedKeyMutation.mutate()}
              >
                {t.create}
              </Button>
            )}
          </div>
        }
      >
        {fkRawToken ? (
          <div className="space-y-3">
            <div className="rounded-md border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-700 dark:text-amber-300">
              <div className="flex items-center gap-1.5 font-semibold">
                <Shield className="h-4 w-4" />
                {t.nodes.fedKeyCreatedNotice}
              </div>
            </div>
            <div className="flex gap-2">
              <Input dir="ltr" readOnly value={fkRawToken} className="font-mono text-xs" />
              <Button size="sm" variant="secondary" onClick={() => handleCopy('fedkey', fkRawToken)}>
                {copiedKey === 'fedkey' ? (
                  <Check className="h-3.5 w-3.5 text-emerald-500" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
              </Button>
            </div>
          </div>
        ) : (
          <div className="space-y-3">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.nodes.fedKeyName}</label>
              <Input
                value={fkName}
                onChange={(e) => setFkName(e.target.value)}
                placeholder={t.nodes.fedKeyNamePlaceholder}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.nodes.permissionLevel}
              </label>
              <Select
                value={fkPerm}
                onChange={(v) => setFkPerm(v as FederationPermissionLevel)}
                options={permOptions}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.nodes.fedKeyExpiry}</label>
              <DateDurationPicker value={fkExpiryDate} onChange={setFkExpiryDate} />
            </div>
            {allNodes.length > 0 && (
              <div>
                <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                  {t.nodes.fedKeyScope}
                </label>
                <div className="flex flex-wrap gap-1.5">
                  {allNodes.map((n) => {
                    const selected = fkNodeIds.includes(n.id);
                    return (
                      <button
                        key={n.id}
                        type="button"
                        onClick={() =>
                          setFkNodeIds((prev) =>
                            prev.includes(n.id) ? prev.filter((x) => x !== n.id) : [...prev, n.id],
                          )
                        }
                        className={`rounded-md border px-2.5 py-1 text-xs transition-colors ${
                          selected
                            ? 'border-emerald-500 bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                            : 'border-hairline bg-subtle text-inkSecondary hover:border-hairlineHover'
                        }`}
                      >
                        {n.name}
                      </button>
                    );
                  })}
                </div>
              </div>
            )}
            {fkError && (
              <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-400">
                {fkError}
              </div>
            )}
          </div>
        )}
      </Modal>

      <Modal
        open={Boolean(explorerPanel)}
        size="xl"
        title={explorerPanel ? `${explorerPanel.name} · ${explorerPanel.panel_type.toUpperCase()}` : ''}
        onClose={() => setExplorerPanel(null)}
        footer={
          <div className="flex w-full items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              {explorerPanel && permBadge(explorerPanel.permission_level)}
            </div>
            <Button size="sm" variant="secondary" onClick={() => setExplorerPanel(null)}>
              {t.close}
            </Button>
          </div>
        }
      >
        {explorerPanel && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline pb-3">
              <div className="flex items-center gap-1.5">
                <Button
                  size="sm"
                  variant={explorerTab === 'inbounds' ? 'primary' : 'secondary'}
                  onClick={() => setExplorerTab('inbounds')}
                >
                  <Layers className="h-3.5 w-3.5" />
                  {t.nodes.remoteInbounds} ({remoteInbounds.length})
                </Button>
                <Button
                  size="sm"
                  variant={explorerTab === 'clients' ? 'primary' : 'secondary'}
                  onClick={() => setExplorerTab('clients')}
                >
                  <Users className="h-3.5 w-3.5" />
                  {t.nodes.remoteClients} ({remoteClients.length})
                </Button>
              </div>
              <div className="flex items-center gap-1.5">
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => {
                    remoteInboundsQuery.refetch();
                    remoteClientsQuery.refetch();
                  }}
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                </Button>
                {explorerPanel.permission_level !== 'read_only' && (
                  <Button
                    size="sm"
                    onClick={() => {
                      setRcInboundId(remoteInbounds[0]?.id ?? '');
                      setRcEmail('');
                      setRcTrafficGb('0');
                      setRcLimitIp('0');
                      setRcFlow('');
                      setRcLocalClientId('');
                      setRcError('');
                      setExplorerTab('clients');
                      setAddRemoteClientOpen((v) => !v);
                    }}
                  >
                    <Plus className="h-3.5 w-3.5" />
                    {t.nodes.addRemoteClient}
                  </Button>
                )}
              </div>
            </div>

            {addRemoteClientOpen && explorerPanel.permission_level !== 'read_only' && (
              <Card className="space-y-3 border-emerald-500/30 bg-emerald-500/5 p-3.5">
                <div className="text-xs font-semibold text-ink">{t.nodes.addRemoteClient}</div>
                <div className="grid gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs text-inkSecondary">{t.nodes.remoteInbounds}</label>
                    <Select
                      value={rcInboundId}
                      onChange={setRcInboundId}
                      options={remoteInboundOptions}
                      placeholder={t.nodes.remoteInbounds}
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-inkSecondary">{t.clients.emailOrName}</label>
                    <Input
                      dir="ltr"
                      value={rcEmail}
                      onChange={(e) => setRcEmail(e.target.value)}
                      placeholder="user-de-01"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-inkSecondary">{t.clients.trafficLimitGB}</label>
                    <UnitInput
                      dir="ltr"
                      type="number"
                      unit="GB"
                      value={rcTrafficGb}
                      onChange={(e) => setRcTrafficGb(e.target.value)}
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-inkSecondary">{t.clients.maxDevices}</label>
                    <Input
                      dir="ltr"
                      type="number"
                      min={0}
                      value={rcLimitIp}
                      onChange={(e) => setRcLimitIp(e.target.value)}
                    />
                  </div>
                </div>
                <div>
                  <label className="mb-1 block text-xs text-inkSecondary">{t.nodes.linkLocalClient}</label>
                  <Select
                    value={rcLocalClientId}
                    onChange={setRcLocalClientId}
                    options={localClientOptions}
                  />
                </div>
                {rcError && (
                  <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-400">
                    {rcError}
                  </div>
                )}
                <div className="flex justify-end gap-2">
                  <Button size="sm" variant="secondary" onClick={() => setAddRemoteClientOpen(false)}>
                    {t.cancel}
                  </Button>
                  <Button
                    size="sm"
                    disabled={!rcInboundId || !rcEmail.trim() || createRemoteClientMutation.isPending}
                    onClick={() => createRemoteClientMutation.mutate()}
                  >
                    {t.create}
                  </Button>
                </div>
              </Card>
            )}

            {explorerTab === 'inbounds' ? (
              <div className="space-y-2">
                {remoteInboundsQuery.isLoading ? (
                  <div className="py-8 text-center text-xs text-inkMuted">{t.loading}</div>
                ) : remoteInbounds.length === 0 ? (
                  <div className="py-8 text-center text-xs text-inkMuted">{t.noData}</div>
                ) : (
                  <div className="overflow-x-auto rounded-md border border-hairline">
                    <table className="w-full text-start text-xs">
                      <thead>
                        <tr className="border-b border-hairline bg-subtle text-inkMuted">
                          <th className="px-3 py-2 text-start font-medium">ID</th>
                          <th className="px-3 py-2 text-start font-medium">{t.inbounds.tag}</th>
                          <th className="px-3 py-2 text-start font-medium">{t.nodes.protocol}</th>
                          <th className="px-3 py-2 text-start font-medium">{t.inbounds.listenPort}</th>
                          <th className="px-3 py-2 text-start font-medium">{t.nav.client}</th>
                          <th className="px-3 py-2 text-start font-medium">{t.status}</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-hairline">
                        {remoteInbounds.map((inb) => (
                          <tr key={inb.id}>
                            <td dir="ltr" className="px-3 py-2 font-mono text-inkMuted">
                              {inb.id}
                            </td>
                            <td className="px-3 py-2 font-medium text-ink">{inb.remark || inb.tag}</td>
                            <td className="px-3 py-2">
                              <Badge tone="neutral">{inb.protocol.toUpperCase()}</Badge>
                            </td>
                            <td dir="ltr" className="px-3 py-2 font-mono text-inkSecondary">
                              {inb.port}
                            </td>
                            <td dir="ltr" className="px-3 py-2 font-mono text-inkSecondary">
                              {inb.client_count}
                            </td>
                            <td className="px-3 py-2">
                              <Badge tone={inb.enabled ? 'emerald' : 'rose'}>
                                {inb.enabled ? t.enabled : t.disabled}
                              </Badge>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            ) : (
              <div className="space-y-2">
                {remoteClientsQuery.isLoading ? (
                  <div className="py-8 text-center text-xs text-inkMuted">{t.loading}</div>
                ) : remoteClients.length === 0 ? (
                  <div className="py-8 text-center text-xs text-inkMuted">{t.noData}</div>
                ) : (
                  <div className="overflow-x-auto rounded-md border border-hairline">
                    <table className="w-full text-start text-xs">
                      <thead>
                        <tr className="border-b border-hairline bg-subtle text-inkMuted">
                          <th className="px-3 py-2 text-start font-medium">{t.clients.emailOrName}</th>
                          <th className="px-3 py-2 text-start font-medium">{t.inbounds.tag}</th>
                          <th className="px-3 py-2 text-start font-medium">{t.clients.traffic}</th>
                          <th className="px-3 py-2 text-start font-medium">{t.status}</th>
                          <th className="px-3 py-2 text-end font-medium">{t.actions}</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-hairline">
                        {remoteClients.map((c) => (
                          <tr key={`${c.inbound_id}-${c.client_key}`}>
                            <td className="px-3 py-2 font-medium text-ink">
                              <div className="flex items-center gap-1.5">
                                {c.online && <span className="h-2 w-2 rounded-full bg-emerald-500" />}
                                <span>{c.email}</span>
                              </div>
                            </td>
                            <td className="px-3 py-2 text-inkSecondary">
                              {c.inbound_tag} ({c.protocol.toUpperCase()})
                            </td>
                            <td dir="ltr" className="px-3 py-2 font-mono text-inkSecondary">
                              {formatBytes(c.traffic_used_bytes)}
                              {c.traffic_limit_bytes > 0 ? ` / ${formatBytes(c.traffic_limit_bytes)}` : ' / ∞'}
                            </td>
                            <td className="px-3 py-2">
                              <Badge tone={c.enabled ? 'emerald' : 'rose'}>
                                {c.enabled ? t.enabled : t.disabled}
                              </Badge>
                            </td>
                            <td className="px-3 py-2">
                              <div className="flex items-center justify-end gap-1">
                                <Button
                                  size="sm"
                                  variant="secondary"
                                  title={t.nodes.shareLinks}
                                  onClick={() => handleExportRemoteClient(c)}
                                >
                                  <QrCode className="h-3.5 w-3.5" />
                                </Button>
                                {explorerPanel.permission_level !== 'read_only' && (
                                  <>
                                    <Button
                                      size="sm"
                                      variant="secondary"
                                      onClick={() => toggleRemoteClientMutation.mutate(c)}
                                    >
                                      <Power className="h-3.5 w-3.5" />
                                    </Button>
                                    <Button
                                      size="sm"
                                      variant="secondary"
                                      title={t.nodes.resetTraffic}
                                      onClick={() => resetRemoteTrafficMutation.mutate(c)}
                                    >
                                      <RotateCcw className="h-3.5 w-3.5" />
                                    </Button>
                                    <Button
                                      size="sm"
                                      variant="danger"
                                      onClick={() => {
                                        if (window.confirm(`Delete remote client "${c.email}"?`)) {
                                          deleteRemoteClientMutation.mutate(c);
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
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </Modal>

      <Modal
        open={Boolean(remoteExportModal)}
        size="md"
        title={remoteExportModal ? `${t.nodes.shareLinks} · ${remoteExportModal.email}` : ''}
        onClose={() => setRemoteExportModal(null)}
      >
        {remoteExportModal && (
          <div className="space-y-3">
            {remoteExportModal.qrUrl && (
              <div className="flex justify-center rounded-lg border border-hairline bg-subtle p-4">
                <img
                  src={remoteExportModal.qrUrl}
                  alt="Remote Client QR"
                  className="h-48 w-48 rounded-md bg-white p-2"
                />
              </div>
            )}
            {remoteExportModal.links.length === 0 ? (
              <div className="py-4 text-center text-xs text-inkMuted">{t.noData}</div>
            ) : (
              remoteExportModal.links.map((uri, idx) => (
                <div key={idx} className="space-y-1.5">
                  <pre
                    dir="ltr"
                    className="max-h-28 overflow-auto rounded-md border border-hairline bg-panel p-2.5 font-mono text-[11px] text-emerald-600 dark:text-emerald-400 break-all whitespace-pre-wrap"
                  >
                    {uri}
                  </pre>
                  <div className="flex justify-end">
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => handleCopy(`uri-${idx}`, uri)}
                    >
                      {copiedKey === `uri-${idx}` ? (
                        <Check className="h-3.5 w-3.5 text-emerald-500" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                      {copiedKey === `uri-${idx}` ? t.copied : t.copy}
                    </Button>
                  </div>
                </div>
              ))
            )}
          </div>
        )}
      </Modal>
    </div>
  );
}
