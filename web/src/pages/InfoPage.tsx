import { useEffect, useMemo, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  AlertTriangle,
  ArchiveRestore,
  ArrowDownCircle,
  ArrowRight,
  ArrowUpCircle,
  Check,
  ChevronDown,
  ChevronUp,
  Clock,
  Cpu,
  Database,
  Download,
  DownloadCloud,
  ExternalLink,
  Globe,
  HardDrive,
  Loader2,
  MemoryStick,
  Network,
  Package,
  Power,
  RefreshCw,
  RotateCw,
  Server,
  Shield,
  Trash2,
  Upload,
  Users,
  Wifi,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api, ApiError } from '../lib/api';
import { useI18n } from '../i18n/I18nContext';
import { useTheme } from '../theme/ThemeContext';
import { formatBytes } from '../lib/utils';
import type { Admin, NodeServer, ReleaseEntry, TunnelItem } from '../types';
import { Badge, Button, Card, Input, Modal } from '../components/ui/Primitives';
import { Select } from '../components/ui/Select';

function formatLocalTime(iso: string): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) {
    return iso.slice(11, 19);
  }
  return d.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

function formatUptime(sec?: number): string {
  if (!sec || sec <= 0) return '-';
  const days = Math.floor(sec / 86400);
  const hours = Math.floor((sec % 86400) / 3600);
  const mins = Math.floor((sec % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h ${mins}m`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${Math.max(1, mins)}m`;
}

function Meter({ label, value, color }: { label: string; value: number; color: string }) {
  const pct = Math.min(100, Math.max(0, Math.round(value)));
  return (
    <div>
      <div className="mb-1 flex items-center justify-between text-xs">
        <span className="text-inkMuted">{label}</span>
        <span dir="ltr" className="font-mono text-ink">
          {pct}%
        </span>
      </div>
      <div className="h-1.5 overflow-hidden rounded-full bg-hairline">
        <div className={`h-full rounded-full transition-all ${color}`} style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

export function InfoPage({ currentAdmin }: { currentAdmin?: Admin }) {
  const { lang, t } = useI18n();
  const isFa = lang === 'fa';
  const { theme } = useTheme();
  const queryClient = useQueryClient();
  const isSuper = !currentAdmin || currentAdmin.role === 'super_admin';
  const [expandedNode, setExpandedNode] = useState<number | null>(null);

  const [opsFeedback, setOpsFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [backupBusy, setBackupBusy] = useState(false);
  const [restoreOpen, setRestoreOpen] = useState(false);
  const [restoreFile, setRestoreFile] = useState<File | null>(null);
  const [restorePassphrase, setRestorePassphrase] = useState('');
  const restoreInputRef = useRef<HTMLInputElement | null>(null);
  const [restartConfirmOpen, setRestartConfirmOpen] = useState(false);
  const [restartingPanel, setRestartingPanel] = useState(false);

  const [panelVersionModalOpen, setPanelVersionModalOpen] = useState(false);
  const [xrayVersionModalOpen, setXrayVersionModalOpen] = useState(false);
  const [selectedPanelRelease, setSelectedPanelRelease] = useState<ReleaseEntry | null>(null);
  const [selectedXrayRelease, setSelectedXrayRelease] = useState<ReleaseEntry | null>(null);
  const [xrayTargetNodeId, setXrayTargetNodeId] = useState<string>('all');
  const [versionApplying, setVersionApplying] = useState(false);

  const infoQuery = useQuery({
    queryKey: ['dashboard-info'],
    queryFn: api.dashboardInfo,
    refetchInterval: 10000,
  });

  const releasesQuery = useQuery({
    queryKey: ['system-releases'],
    queryFn: () => api.getSystemReleases(false),
    enabled: isSuper && (panelVersionModalOpen || xrayVersionModalOpen),
    staleTime: 60_000,
  });

  useEffect(() => {
    if (!restartingPanel) return;
    let active = true;
    const poll = async () => {
      await new Promise((r) => setTimeout(r, 1800));
      for (let i = 0; i < 40 && active; i++) {
        try {
          const ok = await api.healthCheck();
          if (ok && active) {
            window.location.reload();
            return;
          }
        } catch {
        }
        await new Promise((r) => setTimeout(r, 1200));
      }
      if (active) {
        setRestartingPanel(false);
      }
    };
    poll();
    return () => {
      active = false;
    };
  }, [restartingPanel]);

  const handleQuickBackup = async () => {
    setOpsFeedback(null);
    setBackupBusy(true);
    try {
      const { blob, filename } = await api.downloadBackupBlob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setOpsFeedback({
        type: 'err',
        text: err instanceof ApiError ? err.message : 'Backup download failed',
      });
    } finally {
      setBackupBusy(false);
    }
  };

  const handleConfirmQuickRestore = async () => {
    if (!restoreFile) return;
    setOpsFeedback(null);
    setBackupBusy(true);
    try {
      await api.restoreBackupFile(restoreFile, restorePassphrase.trim() || undefined);
      setRestoreOpen(false);
      setRestoreFile(null);
      setRestorePassphrase('');
      queryClient.invalidateQueries();
      setOpsFeedback({ type: 'ok', text: t.settings.restoreSuccess });
    } catch (err) {
      setOpsFeedback({
        type: 'err',
        text: err instanceof ApiError ? err.message : 'Restore failed',
      });
    } finally {
      setBackupBusy(false);
    }
  };

  const handleConfirmRestartPanel = async () => {
    setRestartConfirmOpen(false);
    setOpsFeedback(null);
    try {
      await api.restartPanel();
      setRestartingPanel(true);
    } catch (err) {
      setOpsFeedback({
        type: 'err',
        text: err instanceof ApiError ? err.message : 'Restart request failed',
      });
    }
  };

  const handleApplyPanelVersion = async () => {
    if (!selectedPanelRelease) return;
    setVersionApplying(true);
    setOpsFeedback(null);
    try {
      await api.changePanelVersion(selectedPanelRelease.tag_name);
      setPanelVersionModalOpen(false);
      setSelectedPanelRelease(null);
      setOpsFeedback({
        type: 'ok',
        text: isFa
          ? `نسخه پنل به ${selectedPanelRelease.tag_name} تغییر کرد. در حال راه‌اندازی مجدد...`
          : `Panel switched to ${selectedPanelRelease.tag_name}. Restarting service...`,
      });
      setRestartingPanel(true);
    } catch (err) {
      setOpsFeedback({
        type: 'err',
        text: err instanceof ApiError ? err.message : 'Failed to change panel version',
      });
    } finally {
      setVersionApplying(false);
    }
  };

  const handleApplyXrayVersion = async () => {
    if (!selectedXrayRelease) return;
    setVersionApplying(true);
    setOpsFeedback(null);
    try {
      if (xrayTargetNodeId === 'all') {
        const res = await api.setAllNodesXrayVersion(selectedXrayRelease.tag_name);
        setOpsFeedback({
          type: 'ok',
          text: isFa
            ? `دستور تغییر هسته Xray به ${selectedXrayRelease.tag_name} برای ${res.triggered.length} نود ارسال شد.`
            : `Xray ${selectedXrayRelease.tag_name} dispatched to ${res.triggered.length} online node(s).`,
        });
      } else {
        await api.setNodeXrayVersion(Number(xrayTargetNodeId), selectedXrayRelease.tag_name);
        setOpsFeedback({
          type: 'ok',
          text: isFa
            ? `دستور تغییر هسته Xray به ${selectedXrayRelease.tag_name} برای نود انتخابی ارسال شد.`
            : `Xray ${selectedXrayRelease.tag_name} dispatched to selected node.`,
        });
      }
      setXrayVersionModalOpen(false);
      setSelectedXrayRelease(null);
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    } catch (err) {
      setOpsFeedback({
        type: 'err',
        text: err instanceof ApiError ? err.message : 'Failed to change Xray version',
      });
    } finally {
      setVersionApplying(false);
    }
  };

  const updateNodeMutation = useMutation({
    mutationFn: (id: number) => api.updateNode(id, true),
    onSuccess: () => {
      setOpsFeedback({ type: 'ok', text: t.nodes.updateDispatched });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    },
    onError: (err) =>
      setOpsFeedback({
        type: 'err',
        text: err instanceof ApiError ? err.message : 'Update dispatch failed',
      }),
  });

  const restartEngineMutation = useMutation({
    mutationFn: (id: number) => api.restartNodeEngine(id, 'all'),
    onSuccess: () => {
      setOpsFeedback({ type: 'ok', text: t.info.engineRestartSent });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    },
    onError: (err) =>
      setOpsFeedback({
        type: 'err',
        text: err instanceof ApiError ? err.message : 'Restart engine failed',
      }),
  });

  const data = infoQuery.data;
  const masterVersion = data?.master_version ?? 'v0.6.0';
  const dbEngine = (data?.db_engine || 'sqlite').toLowerCase();
  const dbEngineLabel = dbEngine === 'postgres' || dbEngine === 'postgresql' ? 'PostgreSQL' : 'SQLite';
  const liveXrayVersion = data?.xray_version || '';
  const chartData = useMemo(() => {
    const source = (data?.live_metrics && data.live_metrics.length > 0 ? data.live_metrics : data?.traffic_timeline) ?? [];
    return source.map((pt) => ({
      time: formatLocalTime(pt.timestamp),
      rxKB: Number((pt.rx_bytes / 1024).toFixed(1)),
      txKB: Number((pt.tx_bytes / 1024).toFixed(1)),
      tcp: pt.tcp_connections ?? 0,
      udp: pt.udp_connections ?? 0,
      online: pt.online_clients ?? 0,
    }));
  }, [data?.live_metrics, data?.traffic_timeline]);

  const allNodes = data?.nodes ?? [];
  const vpnNodes = useMemo(() => allNodes.filter((n) => n.node_role !== 'mixel'), [allNodes]);
  const mixelNodes = useMemo(() => allNodes.filter((n) => n.node_role === 'mixel'), [allNodes]);
  const tunnels = data?.tunnels ?? [];
  const nodePanels = data?.node_panels ?? [];

  const avgRttForMixel = (nodeId: number): number | null => {
    const owned = tunnels.filter((tun) => tun.iran_node_id === nodeId && tun.enabled && tun.latency_ms > 0);
    if (owned.length === 0) return null;
    const sum = owned.reduce((acc, item) => acc + item.latency_ms, 0);
    return sum / owned.length;
  };

  const isDark = theme === 'dark';

  const kpis = [
    {
      label: t.info.totalUsers,
      value: String(data?.total_users ?? 0),
      icon: Users,
      tone: 'text-inkSecondary bg-subtle border-hairline',
    },
    {
      label: t.info.onlineUsers,
      value: String(data?.online_users ?? 0),
      icon: Wifi,
      tone: 'text-emerald-600 dark:text-emerald-400 bg-emerald-500/10 border-emerald-500/25',
    },
    {
      label: t.info.deletedClients,
      value: String(data?.deleted_clients ?? 0),
      icon: Trash2,
      tone: 'text-amber-600 dark:text-amber-400 bg-amber-500/10 border-amber-500/25',
    },
    {
      label: t.info.totalTraffic,
      value: formatBytes(data?.total_traffic_bytes ?? 0),
      icon: Activity,
      tone: 'text-sky-600 dark:text-sky-400 bg-sky-500/10 border-sky-500/25',
    },
  ];

  const renderServerCard = (node: NodeServer, isMixel: boolean) => {
    const expanded = expandedNode === node.id;
    const eng = node.engine_status;
    const combinedErrors = [...(node.error_logs ?? [])];
    if (eng?.xray_error && !combinedErrors.some((e) => e.includes(eng.xray_error!))) {
      combinedErrors.unshift(`xray: ${eng.xray_error}`);
    }
    if (eng?.wg_error && !combinedErrors.some((e) => e.includes(eng.wg_error!))) {
      combinedErrors.unshift(`wireguard: ${eng.wg_error}`);
    }
    const avgRtt = isMixel ? avgRttForMixel(node.id) : null;
    const isOutdated = Boolean(
      masterVersion &&
        !masterVersion.includes('-dev') &&
        node.agent_version &&
        node.agent_version !== masterVersion,
    );
    const upStatus = node.update_status || '';
    const isUpdating = upStatus === 'downloading' || upStatus === 'verifying' || upStatus === 'restarting';

    return (
      <Card key={node.id} className="p-4">
        <div className="flex items-start justify-between gap-2">
          <div className="flex items-center gap-2.5 min-w-0">
            <div
              className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-hairline bg-subtle ${
                isMixel
                  ? 'text-amber-600 dark:text-amber-400'
                  : 'text-emerald-600 dark:text-emerald-400'
              }`}
            >
              {isMixel ? <Network className="h-4 w-4" /> : <Server className="h-4 w-4" />}
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="truncate text-sm font-semibold text-ink">{node.name}</span>
                <Badge tone={isMixel ? 'amber' : 'emerald'}>
                  {isMixel ? t.info.roleIranTunnel : t.info.roleNodeServer}
                </Badge>
                {upStatus === 'downloading' && <Badge tone="amber">{t.info.updateDownloading}</Badge>}
                {upStatus === 'verifying' && <Badge tone="amber">{t.info.updateVerifying}</Badge>}
                {upStatus === 'restarting' && <Badge tone="emerald">{t.info.updateRestarting}</Badge>}
                {upStatus === 'failed' && <Badge tone="rose">{t.info.updateFailed}</Badge>}
                {!isUpdating && isOutdated && (
                  <Badge tone="amber">
                    {t.info.updateAvailable}: {node.agent_version} → {masterVersion}
                  </Badge>
                )}
              </div>
              <div dir="ltr" className="mt-0.5 flex flex-wrap items-center gap-2 font-mono text-[11px] text-inkMuted">
                <span>{node.host}</span>
                {node.agent_version && <span>· {node.agent_version}</span>}
                {eng?.uptime_sec ? (
                  <span className="inline-flex items-center gap-1 text-inkSecondary">
                    <Clock className="h-3 w-3" /> {formatUptime(eng.uptime_sec)}
                  </span>
                ) : null}
              </div>
            </div>
          </div>
          <Badge tone={node.status === 'online' ? 'emerald' : 'rose'}>
            {node.status === 'online' ? t.online : t.offline}
          </Badge>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-1.5">
          {!isMixel ? (
            <>
              <Badge
                tone={
                  eng?.xray_running
                    ? 'emerald'
                    : eng?.xray_error
                      ? 'rose'
                      : 'neutral'
                }
              >
                <Shield className="h-3 w-3" />
                {t.info.xrayEngine}: {eng?.xray_running ? t.info.running : eng?.xray_error ? t.info.stopped : t.info.idle}
              </Badge>
              <Badge
                tone={
                  eng?.wg_running
                    ? 'emerald'
                    : eng?.wg_error
                      ? 'rose'
                      : 'neutral'
                }
              >
                {t.info.wgEngine}:{' '}
                {eng?.wg_running
                  ? `${t.active} (${eng.wg_peers ?? 0})`
                  : eng?.wg_error
                    ? t.info.stopped
                    : t.info.idle}
              </Badge>
              <Badge tone="neutral">
                {t.info.activeInbounds}: {eng?.active_inbounds ?? 0}
              </Badge>
              <Badge tone="neutral">
                {t.info.onlineUsers}: {node.active_clients}
              </Badge>
            </>
          ) : (
            <>
              <Badge tone={node.active_tunnels > 0 ? 'emerald' : 'neutral'}>
                {t.info.activeTunnels}: {node.active_tunnels}
              </Badge>
              <Badge tone={avgRtt !== null && avgRtt < 150 ? 'emerald' : avgRtt !== null ? 'amber' : 'neutral'}>
                {t.info.avgRtt}: {avgRtt !== null ? `${avgRtt.toFixed(1)} ms` : '-'}
              </Badge>
            </>
          )}
        </div>

        <div className="mt-3 grid gap-2.5 sm:grid-cols-3">
          <div className="rounded-md border border-hairline bg-subtle p-2.5">
            <div className="mb-1 flex items-center gap-1 text-[11px] text-inkMuted">
              <Cpu className="h-3 w-3" /> {t.info.cpu}
            </div>
            <Meter label="" value={node.cpu_usage} color="bg-emerald-500" />
          </div>
          <div className="rounded-md border border-hairline bg-subtle p-2.5">
            <div className="mb-1 flex items-center gap-1 text-[11px] text-inkMuted">
              <MemoryStick className="h-3 w-3" /> {t.info.ram}
            </div>
            <Meter label="" value={node.ram_usage} color="bg-sky-500" />
          </div>
          <div className="rounded-md border border-hairline bg-subtle p-2.5">
            <div className="mb-1 flex items-center gap-1 text-[11px] text-inkMuted">
              <HardDrive className="h-3 w-3" /> {t.info.disk}
            </div>
            <Meter label="" value={node.disk_usage} color="bg-amber-500" />
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-hairline pt-2.5 text-xs text-inkMuted">
          <div dir="ltr" className="flex items-center gap-3 font-mono">
            <span className="text-emerald-600 dark:text-emerald-400">↓ {formatBytes(node.net_rx_rate)}/s</span>
            <span className="text-sky-600 dark:text-sky-400">↑ {formatBytes(node.net_tx_rate)}/s</span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {isSuper && node.status === 'online' && (
              <>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={restartEngineMutation.isPending}
                  onClick={() => restartEngineMutation.mutate(node.id)}
                >
                  <RotateCw className="h-3 w-3" />
                  {t.info.restartEngine}
                </Button>
                {(isOutdated || isUpdating) && (
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={updateNodeMutation.isPending || isUpdating}
                    onClick={() => updateNodeMutation.mutate(node.id)}
                  >
                    {isUpdating ? (
                      <Loader2 className="h-3 w-3 animate-spin" />
                    ) : (
                      <DownloadCloud className="h-3 w-3" />
                    )}
                    {t.info.updateNow}
                  </Button>
                )}
              </>
            )}
            <span>
              {t.info.lastSeen}:{' '}
              <span dir="ltr" className="font-mono text-inkSecondary">
                {node.last_seen ? formatLocalTime(node.last_seen) : t.info.never}
              </span>
            </span>
          </div>
        </div>

        <div className="mt-2.5">
          <button
            type="button"
            onClick={() => setExpandedNode(expanded ? null : node.id)}
            className="flex w-full items-center justify-between rounded-md border border-hairline bg-subtle px-3 py-1.5 text-xs text-inkSecondary transition-colors hover:border-hairlineHover hover:text-ink"
          >
            <span className="flex items-center gap-2">
              <AlertTriangle
                className={`h-3.5 w-3.5 ${combinedErrors.length > 0 ? 'text-amber-500' : 'text-inkMuted'}`}
              />
              {t.info.errorLogs} ({combinedErrors.length})
            </span>
            {expanded ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
          </button>
          {expanded && (
            <div
              dir="ltr"
              className="mt-2 max-h-36 overflow-y-auto rounded-md border border-hairline bg-panel p-2.5 font-mono text-[11px] text-inkSecondary"
            >
              {combinedErrors.length === 0 ? (
                <div className="text-inkMuted">{t.info.noErrors}</div>
              ) : (
                combinedErrors.map((line, i) => (
                  <div key={i} className="border-b border-hairline py-1 last:border-0 break-all">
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
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-xl font-semibold tracking-tight text-ink">{t.info.title}</h1>
          <Badge tone={dbEngineLabel === 'PostgreSQL' ? 'sky' : 'neutral'}>
            <Database className="h-3 w-3" />
            {dbEngineLabel}
          </Badge>
          <a
            href="https://github.com/Mrzinex/MixGate"
            target="_blank"
            rel="noopener noreferrer"
            dir="ltr"
            className="inline-flex items-center gap-1 rounded-md border border-hairline bg-subtle px-2 py-0.5 font-mono text-[11px] font-medium text-inkMuted transition-colors hover:border-emerald-500/35 hover:text-ink"
          >
            <span>github.com/Mrzinex/MixGate</span>
            <ExternalLink className="h-2.5 w-2.5" />
          </a>
        </div>
        <div className="flex items-center gap-2">
          <Button
            size="sm"
            variant="secondary"
            onClick={() => infoQuery.refetch()}
            disabled={infoQuery.isFetching}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${infoQuery.isFetching ? 'animate-spin' : ''}`} />
            {t.refresh}
          </Button>
        </div>
      </div>

      {isSuper && (
        <Card className="p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <div className="flex items-center gap-2 rounded-md border border-hairline bg-subtle px-2.5 py-1.5">
                <Package className="h-3.5 w-3.5 text-emerald-500" />
                <span className="text-xs font-medium text-inkMuted">
                  {isFa ? 'پنل MixGate' : 'MixGate Panel'}
                </span>
                <span dir="ltr" className="font-mono text-xs font-semibold text-ink">
                  {masterVersion}
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setSelectedPanelRelease(null);
                    setPanelVersionModalOpen(true);
                  }}
                  className="ms-1 rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-600 transition-colors hover:bg-emerald-500/20 dark:text-emerald-400"
                >
                  {isFa ? 'تغییر نسخه / آپدیت' : 'Change Version'}
                </button>
              </div>

              <div className="flex items-center gap-2 rounded-md border border-hairline bg-subtle px-2.5 py-1.5">
                <Shield className="h-3.5 w-3.5 text-sky-500" />
                <span className="text-xs font-medium text-inkMuted">
                  {isFa ? 'هسته Xray' : 'Xray Core'}
                </span>
                <span dir="ltr" className="font-mono text-xs font-semibold text-ink">
                  {liveXrayVersion || '-'}
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setSelectedXrayRelease(null);
                    setXrayTargetNodeId('all');
                    setXrayVersionModalOpen(true);
                  }}
                  className="ms-1 rounded border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-[11px] font-medium text-sky-600 transition-colors hover:bg-sky-500/20 dark:text-sky-400"
                >
                  {isFa ? 'تغییر نسخه Xray' : 'Change Xray'}
                </button>
              </div>

              <Badge tone="emerald">
                <Clock className="h-3 w-3" />
                {t.info.panelUptime}: <span dir="ltr" className="font-mono">{formatUptime(data?.panel_uptime_sec)}</span>
              </Badge>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant="secondary"
                disabled={backupBusy}
                onClick={handleQuickBackup}
              >
                <Download className="h-3.5 w-3.5 text-emerald-500" />
                {t.info.quickBackup}
              </Button>
              <input
                ref={restoreInputRef}
                type="file"
                accept=".mgbak,application/octet-stream"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0] ?? null;
                  if (f) {
                    setRestoreFile(f);
                    setRestoreOpen(true);
                  }
                  e.target.value = '';
                }}
              />
              <Button
                size="sm"
                variant="secondary"
                disabled={backupBusy}
                onClick={() => restoreInputRef.current?.click()}
              >
                <Upload className="h-3.5 w-3.5 text-sky-500" />
                {t.info.quickRestore}
              </Button>
              <Button
                size="sm"
                variant="danger"
                disabled={restartingPanel}
                onClick={() => setRestartConfirmOpen(true)}
              >
                <Power className="h-3.5 w-3.5" />
                {t.info.restartPanel}
              </Button>
            </div>
          </div>
        </Card>
      )}

      {restartingPanel && (
        <div className="flex items-center gap-3 rounded-lg border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs text-amber-700 dark:text-amber-300">
          <Loader2 className="h-4 w-4 shrink-0 animate-spin" />
          <div>
            <div className="font-semibold">{t.info.restartingPanelTitle}</div>
            <div className="mt-0.5 opacity-90">{t.info.restartingPanelDesc}</div>
          </div>
        </div>
      )}

      {opsFeedback && (
        <div
          className={
            opsFeedback.type === 'ok'
              ? 'rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2 text-xs text-emerald-700 dark:text-emerald-400'
              : 'rounded-md border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-xs text-rose-600 dark:text-rose-400'
          }
        >
          {opsFeedback.text}
        </div>
      )}

      <div className="grid gap-3.5 sm:grid-cols-2 xl:grid-cols-4">
        {kpis.map((kpi) => {
          const Icon = kpi.icon;
          return (
            <Card key={kpi.label} className="p-4">
              <div className="flex items-center justify-between">
                <div>
                  <div className="text-xs font-medium text-inkMuted">{kpi.label}</div>
                  <div dir="ltr" className="mt-1.5 font-mono text-2xl font-semibold text-ink">
                    {kpi.value}
                  </div>
                </div>
                <div className={`flex h-10 w-10 items-center justify-center rounded-lg border ${kpi.tone}`}>
                  <Icon className="h-4 w-4" />
                </div>
              </div>
            </Card>
          );
        })}
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Card className="min-w-0 p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-ink">{t.info.trafficChartTitle}</h2>
            <div className="flex flex-wrap items-center gap-3 text-[11px] text-inkMuted">
              <span className="flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-full bg-[#0A84FF]" />
                {t.info.rxRate}
              </span>
              <span className="flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-full bg-[#5E5CE6]" />
                {t.info.txRate}
              </span>
            </div>
          </div>
          <div dir="ltr" className="h-52 w-full sm:h-56">
            {chartData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={chartData}>
                  <defs>
                    <linearGradient id="rxGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#0A84FF" stopOpacity={0.28} />
                      <stop offset="95%" stopColor="#0A84FF" stopOpacity={0.02} />
                    </linearGradient>
                    <linearGradient id="txGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#5E5CE6" stopOpacity={0.28} />
                      <stop offset="95%" stopColor="#5E5CE6" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke={isDark ? 'rgba(255,255,255,0.08)' : 'rgba(15,23,42,0.08)'} />
                  <XAxis dataKey="time" stroke={isDark ? '#8e8e93' : '#6e6e73'} fontSize={10} minTickGap={24} />
                  <YAxis stroke={isDark ? '#8e8e93' : '#6e6e73'} fontSize={10} width={38} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: isDark ? 'rgba(28, 30, 38, 0.86)' : 'rgba(255, 255, 255, 0.88)',
                      borderColor: isDark ? 'rgba(255, 255, 255, 0.14)' : 'rgba(15, 23, 42, 0.10)',
                      color: isDark ? '#f5f5f7' : '#1d1d1f',
                      borderRadius: '1rem',
                      backdropFilter: 'blur(20px)',
                      fontSize: '12px',
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="rxKB"
                    name={`${t.info.rxRate} (KB/s)`}
                    stroke="#0A84FF"
                    strokeWidth={2}
                    fill="url(#rxGrad)"
                    isAnimationActive={false}
                  />
                  <Area
                    type="monotone"
                    dataKey="txKB"
                    name={`${t.info.txRate} (KB/s)`}
                    stroke="#5E5CE6"
                    strokeWidth={2}
                    fill="url(#txGrad)"
                    isAnimationActive={false}
                  />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex h-full items-center justify-center text-xs text-inkMuted">
                {t.noData}
              </div>
            )}
          </div>
        </Card>

        <Card className="min-w-0 p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-ink">
              {lang === 'fa' ? 'اتصالات فعال (TCP و UDP)' : 'Active Connections (TCP & UDP)'}
            </h2>
            <div className="flex flex-wrap items-center gap-3 text-[11px] text-inkMuted">
              <span className="flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-full bg-[#30D158]" />
                TCP ({data?.tcp_connections ?? 0})
              </span>
              <span className="flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-full bg-[#FF9F0A]" />
                UDP ({data?.udp_connections ?? 0})
              </span>
            </div>
          </div>
          <div dir="ltr" className="h-52 w-full sm:h-56">
            {chartData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={chartData}>
                  <defs>
                    <linearGradient id="tcpGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#30D158" stopOpacity={0.28} />
                      <stop offset="95%" stopColor="#30D158" stopOpacity={0.02} />
                    </linearGradient>
                    <linearGradient id="udpGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#FF9F0A" stopOpacity={0.28} />
                      <stop offset="95%" stopColor="#FF9F0A" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke={isDark ? 'rgba(255,255,255,0.08)' : 'rgba(15,23,42,0.08)'} />
                  <XAxis dataKey="time" stroke={isDark ? '#8e8e93' : '#6e6e73'} fontSize={10} minTickGap={24} />
                  <YAxis stroke={isDark ? '#8e8e93' : '#6e6e73'} fontSize={10} width={34} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: isDark ? 'rgba(28, 30, 38, 0.86)' : 'rgba(255, 255, 255, 0.88)',
                      borderColor: isDark ? 'rgba(255, 255, 255, 0.14)' : 'rgba(15, 23, 42, 0.10)',
                      color: isDark ? '#f5f5f7' : '#1d1d1f',
                      borderRadius: '1rem',
                      backdropFilter: 'blur(20px)',
                      fontSize: '12px',
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="tcp"
                    name="TCP"
                    stroke="#30D158"
                    strokeWidth={2}
                    fill="url(#tcpGrad)"
                    isAnimationActive={false}
                  />
                  <Area
                    type="monotone"
                    dataKey="udp"
                    name="UDP"
                    stroke="#FF9F0A"
                    strokeWidth={2}
                    fill="url(#udpGrad)"
                    isAnimationActive={false}
                  />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex h-full items-center justify-center text-xs text-inkMuted">
                {t.noData}
              </div>
            )}
          </div>
        </Card>

        <Card className="min-w-0 p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-ink">{t.info.onlineUsers}</h2>
            <div className="flex items-center gap-2 text-[11px] text-inkMuted">
              <span className="h-2.5 w-2.5 rounded-full bg-[#BF5AF2]" />
              <span>{data?.online_users ?? 0}</span>
            </div>
          </div>
          <div dir="ltr" className="h-52 w-full sm:h-56">
            {chartData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={chartData}>
                  <defs>
                    <linearGradient id="onlineGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#BF5AF2" stopOpacity={0.30} />
                      <stop offset="95%" stopColor="#BF5AF2" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke={isDark ? 'rgba(255,255,255,0.08)' : 'rgba(15,23,42,0.08)'} />
                  <XAxis dataKey="time" stroke={isDark ? '#8e8e93' : '#6e6e73'} fontSize={10} minTickGap={24} />
                  <YAxis stroke={isDark ? '#8e8e93' : '#6e6e73'} fontSize={10} width={34} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: isDark ? 'rgba(28, 30, 38, 0.86)' : 'rgba(255, 255, 255, 0.88)',
                      borderColor: isDark ? 'rgba(255, 255, 255, 0.14)' : 'rgba(15, 23, 42, 0.10)',
                      color: isDark ? '#f5f5f7' : '#1d1d1f',
                      borderRadius: '1rem',
                      backdropFilter: 'blur(20px)',
                      fontSize: '12px',
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="online"
                    name={t.info.onlineUsers}
                    stroke="#BF5AF2"
                    strokeWidth={2}
                    fill="url(#onlineGrad)"
                    isAnimationActive={false}
                  />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex h-full items-center justify-center text-xs text-inkMuted">
                {t.noData}
              </div>
            )}
          </div>
        </Card>
      </div>

      {tunnels.length > 0 && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-ink">{t.info.tunnelsHealthTitle}</h2>
            <div className="flex items-center gap-1.5">
              <Badge tone="emerald">
                {tunnels.filter((x) => x.status === 'up').length} {t.info.statusUp}
              </Badge>
              <Badge tone="amber">
                {tunnels.filter((x) => x.status === 'degraded').length} {t.info.statusDegraded}
              </Badge>
              <Badge tone="rose">
                {tunnels.filter((x) => x.status === 'down').length} {t.info.statusDown}
              </Badge>
            </div>
          </div>

          <div className="grid gap-3 md:grid-cols-2">
            {tunnels.map((tun: TunnelItem) => {
              const tone =
                tun.status === 'up'
                  ? 'emerald'
                  : tun.status === 'degraded'
                    ? 'amber'
                    : tun.status === 'down'
                      ? 'rose'
                      : 'neutral';
              const label =
                tun.status === 'up'
                  ? t.info.statusUp
                  : tun.status === 'degraded'
                    ? t.info.statusDegraded
                    : tun.status === 'down'
                      ? t.info.statusDown
                      : t.info.statusPending;
              return (
                <Card key={tun.id} className="p-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Network className="h-4 w-4 text-emerald-500" />
                      <span className="text-xs font-semibold text-ink">{tun.name}</span>
                      <Badge tone="neutral">{tun.mode.toUpperCase()}</Badge>
                    </div>
                    <Badge tone={tone}>{label}</Badge>
                  </div>
                  <div
                    dir="ltr"
                    className="mt-2.5 flex flex-wrap items-center justify-between gap-2 rounded-md border border-hairline bg-subtle px-2.5 py-1.5 font-mono text-[11px]"
                  >
                    <span className="flex items-center gap-1.5 text-inkSecondary">
                      <span className="text-amber-600 dark:text-amber-400">{tun.iran_node_name}</span>
                      :{tun.listen_port}
                      <ArrowRight className="h-3 w-3 text-emerald-500" />
                      <span className="text-emerald-600 dark:text-emerald-400">{tun.foreign_node_name}</span>
                      :{tun.target_port}
                    </span>
                    <span className="text-inkMuted">
                      {tun.latency_ms.toFixed(1)} ms · {tun.packet_loss.toFixed(0)}% loss
                    </span>
                  </div>
                </Card>
              );
            })}
          </div>
        </div>
      )}

      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-ink">{t.info.vpnNodesGroup}</h2>
          <Badge tone="emerald">
            {vpnNodes.filter((n) => n.status === 'online').length} / {vpnNodes.length} {t.online}
          </Badge>
        </div>

        {vpnNodes.length === 0 ? (
          <Card className="p-6 text-center text-xs text-inkMuted">{t.info.noNodes}</Card>
        ) : (
          <div className="grid gap-3.5 md:grid-cols-2">
            {vpnNodes.map((node) => renderServerCard(node, false))}
          </div>
        )}
      </div>

      {mixelNodes.length > 0 && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-ink">{t.info.iranRelaysGroup}</h2>
            <Badge tone="amber">
              {mixelNodes.filter((n) => n.status === 'online').length} / {mixelNodes.length} {t.online}
            </Badge>
          </div>
          <div className="grid gap-3.5 md:grid-cols-2">
            {mixelNodes.map((node) => renderServerCard(node, true))}
          </div>
        </div>
      )}

      {nodePanels.length > 0 && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-ink">{t.info.remotePanelsGroup}</h2>
            <Badge tone="emerald">
              {nodePanels.filter((p) => p.status === 'online').length} / {nodePanels.length} {t.online}
            </Badge>
          </div>

          <div className="grid gap-3.5 md:grid-cols-2">
            {nodePanels.map((panel) => {
              const is3xui = panel.panel_type === '3xui';
              const tone =
                panel.status === 'online'
                  ? 'emerald'
                  : panel.status === 'auth_error'
                    ? 'amber'
                    : 'rose';
              const statusText =
                panel.status === 'online'
                  ? t.online
                  : panel.status === 'auth_error'
                    ? t.info.authError
                    : t.offline;
              return (
                <Card key={panel.id} className="p-4">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <div
                        className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-hairline bg-subtle ${
                          is3xui
                            ? 'text-sky-600 dark:text-sky-400'
                            : 'text-emerald-600 dark:text-emerald-400'
                        }`}
                      >
                        {is3xui ? <Globe className="h-4 w-4" /> : <Server className="h-4 w-4" />}
                      </div>
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="truncate text-sm font-semibold text-ink">{panel.name}</span>
                          <Badge tone={is3xui ? 'amber' : 'emerald'}>
                            {is3xui ? t.info.roleNodePanel3xui : t.info.roleNodePanelMixGate}
                          </Badge>
                        </div>
                        <div dir="ltr" className="truncate font-mono text-xs text-inkMuted">
                          {panel.base_url}
                          {panel.detected_version ? ` · ${panel.detected_version}` : ''}
                        </div>
                      </div>
                    </div>
                    <Badge tone={tone}>{statusText}</Badge>
                  </div>

                  <div className="mt-3.5 grid gap-2.5 sm:grid-cols-2">
                    <div className="rounded-md border border-hairline bg-subtle p-2.5">
                      <div className="mb-1 flex items-center gap-1 text-[11px] text-inkMuted">
                        <Cpu className="h-3 w-3" /> {t.info.cpu}
                      </div>
                      <Meter label="" value={panel.cpu_usage} color="bg-emerald-500" />
                    </div>
                    <div className="rounded-md border border-hairline bg-subtle p-2.5">
                      <div className="mb-1 flex items-center gap-1 text-[11px] text-inkMuted">
                        <MemoryStick className="h-3 w-3" /> {t.info.ram}
                      </div>
                      <Meter label="" value={panel.ram_usage} color="bg-sky-500" />
                    </div>
                  </div>

                  <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-hairline pt-2.5 text-xs text-inkMuted">
                    <div>
                      {t.info.activeClients}:{' '}
                      <span className="font-mono font-semibold text-ink">{panel.online_clients}</span>
                    </div>
                    <div>
                      {t.nodes.inboundsCount}:{' '}
                      <span className="font-mono font-semibold text-ink">{panel.inbound_count}</span>
                    </div>
                    <div>
                      {t.info.lastSeen}:{' '}
                      <span dir="ltr" className="font-mono text-inkSecondary">
                        {panel.last_seen ? formatLocalTime(panel.last_seen) : t.info.never}
                      </span>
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
                </Card>
              );
            })}
          </div>
        </div>
      )}

      <Modal
        open={panelVersionModalOpen}
        title={isFa ? 'مدیریت نسخه پنل MixGate' : 'MixGate Panel Version Manager'}
        onClose={() => {
          setPanelVersionModalOpen(false);
          setSelectedPanelRelease(null);
        }}
        size="lg"
      >
        <div className="space-y-3.5">
          <div className="flex items-center justify-between rounded-md border border-hairline bg-subtle px-3 py-2 text-xs">
            <span className="text-inkMuted">
              {isFa ? 'نسخه فعلی:' : 'Current version:'}{' '}
              <span dir="ltr" className="font-mono font-semibold text-ink">
                {releasesQuery.data?.current_panel_version || masterVersion}
              </span>
            </span>
            <a
              href="https://github.com/Mrzinex/MixGate/releases"
              target="_blank"
              rel="noopener noreferrer"
              dir="ltr"
              className="inline-flex items-center gap-1 font-mono text-[11px] text-emerald-600 hover:underline dark:text-emerald-400"
            >
              Releases <ExternalLink className="h-3 w-3" />
            </a>
          </div>

          {releasesQuery.isLoading ? (
            <div className="flex items-center justify-center gap-2 py-8 text-xs text-inkMuted">
              <Loader2 className="h-4 w-4 animate-spin" />
              {isFa ? 'در حال دریافت لیست نسخه‌ها از گیت‌هاب...' : 'Fetching releases from GitHub...'}
            </div>
          ) : releasesQuery.data?.panel_error ? (
            <div className="rounded-md border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-600 dark:text-rose-400">
              {releasesQuery.data.panel_error}
            </div>
          ) : (
            <div className="max-h-72 space-y-1.5 overflow-y-auto pe-1">
              {(releasesQuery.data?.panel_releases ?? []).map((rel) => {
                const isSelected = selectedPanelRelease?.tag_name === rel.tag_name;
                const isCurrent = rel.is_current || rel.direction === 'current';
                return (
                  <button
                    key={rel.tag_name}
                    type="button"
                    disabled={isCurrent}
                    onClick={() => setSelectedPanelRelease(rel)}
                    className={`flex w-full items-center justify-between rounded-md border px-3 py-2 text-start transition-colors ${
                      isCurrent
                        ? 'cursor-default border-emerald-500/30 bg-emerald-500/5 opacity-80'
                        : isSelected
                          ? 'border-emerald-500 bg-emerald-500/10'
                          : 'border-hairline bg-surface hover:border-hairlineHover hover:bg-subtle'
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span dir="ltr" className="font-mono text-xs font-semibold text-ink">
                          {rel.tag_name}
                        </span>
                        {rel.is_latest && <Badge tone="emerald">{isFa ? 'آخرین' : 'Latest'}</Badge>}
                        {isCurrent && <Badge tone="neutral">{isFa ? 'فعلی' : 'Current'}</Badge>}
                        {rel.direction === 'upgrade' && (
                          <Badge tone="emerald">
                            <ArrowUpCircle className="h-3 w-3" />
                            {isFa ? 'ارتقا' : 'Upgrade'}
                          </Badge>
                        )}
                        {rel.direction === 'downgrade' && (
                          <Badge tone="amber">
                            <ArrowDownCircle className="h-3 w-3" />
                            {isFa ? 'تنزل نسخه' : 'Downgrade'}
                          </Badge>
                        )}
                      </div>
                      {rel.published_at && (
                        <div dir="ltr" className="mt-0.5 font-mono text-[10px] text-inkMuted">
                          {rel.published_at.slice(0, 10)}
                        </div>
                      )}
                    </div>
                    {isSelected && <Check className="h-4 w-4 shrink-0 text-emerald-500" />}
                  </button>
                );
              })}
              {(releasesQuery.data?.panel_releases ?? []).length === 0 && (
                <div className="py-6 text-center text-xs text-inkMuted">{t.noData}</div>
              )}
            </div>
          )}

          {selectedPanelRelease && (
            <div className="rounded-md border border-amber-500/30 bg-amber-500/10 p-2.5 text-xs text-amber-700 dark:text-amber-300">
              {isFa
                ? `آیا مطمئن هستید که می‌خواهید پنل و نودهای متصل را به نسخه ${selectedPanelRelease.tag_name} تغییر دهید؟ سرویس پنل برای چند ثانیه ریستارت می‌شود.`
                : `Switch MixGate Panel and connected agents to ${selectedPanelRelease.tag_name}? The panel service will restart briefly.`}
            </div>
          )}

          <div className="flex justify-end gap-2">
            <Button
              variant="secondary"
              onClick={() => {
                setPanelVersionModalOpen(false);
                setSelectedPanelRelease(null);
              }}
            >
              {t.cancel}
            </Button>
            <Button
              variant="primary"
              disabled={!selectedPanelRelease || versionApplying}
              onClick={handleApplyPanelVersion}
            >
              {versionApplying ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <DownloadCloud className="h-3.5 w-3.5" />}
              {selectedPanelRelease
                ? isFa
                  ? `نصب ${selectedPanelRelease.tag_name}`
                  : `Install ${selectedPanelRelease.tag_name}`
                : isFa
                  ? 'یک نسخه انتخاب کنید'
                  : 'Select a version'}
            </Button>
          </div>
        </div>
      </Modal>

      <Modal
        open={xrayVersionModalOpen}
        title={isFa ? 'تغییر نسخه هسته Xray-core' : 'Xray-core Version Manager'}
        onClose={() => {
          setXrayVersionModalOpen(false);
          setSelectedXrayRelease(null);
        }}
        size="lg"
      >
        <div className="space-y-3.5">
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {isFa ? 'نود هدف' : 'Target Node'}
              </label>
              <Select
                value={xrayTargetNodeId}
                onChange={setXrayTargetNodeId}
                options={[
                  {
                    value: 'all',
                    label: isFa
                      ? `همه نودهای آنلاین (${vpnNodes.filter((n) => n.status === 'online').length})`
                      : `All Online VPN Nodes (${vpnNodes.filter((n) => n.status === 'online').length})`,
                  },
                  ...vpnNodes.map((n) => ({
                    value: String(n.id),
                    label: `${n.name} (${n.engine_status?.xray_version || n.status})`,
                  })),
                ]}
              />
            </div>
            <div className="flex flex-col justify-end">
              <div className="rounded-md border border-hairline bg-subtle px-3 py-2 text-xs">
                <span className="text-inkMuted">{isFa ? 'نسخه فعال:' : 'Active:'} </span>
                <span dir="ltr" className="font-mono font-semibold text-ink">
                  {liveXrayVersion || '-'}
                </span>
              </div>
            </div>
          </div>

          {releasesQuery.isLoading ? (
            <div className="flex items-center justify-center gap-2 py-8 text-xs text-inkMuted">
              <Loader2 className="h-4 w-4 animate-spin" />
              {isFa ? 'در حال دریافت نسخه‌های Xray-core...' : 'Fetching Xray-core releases...'}
            </div>
          ) : releasesQuery.data?.xray_error ? (
            <div className="rounded-md border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-600 dark:text-rose-400">
              {releasesQuery.data.xray_error}
            </div>
          ) : (
            <div className="max-h-72 space-y-1.5 overflow-y-auto pe-1">
              {(releasesQuery.data?.xray_releases ?? []).map((rel) => {
                const isSelected = selectedXrayRelease?.tag_name === rel.tag_name;
                const isCurrent = rel.is_current || rel.direction === 'current';
                return (
                  <button
                    key={rel.tag_name}
                    type="button"
                    onClick={() => setSelectedXrayRelease(rel)}
                    className={`flex w-full items-center justify-between rounded-md border px-3 py-2 text-start transition-colors ${
                      isSelected
                        ? 'border-sky-500 bg-sky-500/10'
                        : isCurrent
                          ? 'border-emerald-500/30 bg-emerald-500/5 hover:border-hairlineHover'
                          : 'border-hairline bg-surface hover:border-hairlineHover hover:bg-subtle'
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span dir="ltr" className="font-mono text-xs font-semibold text-ink">
                          {rel.tag_name}
                        </span>
                        {rel.is_latest && <Badge tone="emerald">{isFa ? 'آخرین' : 'Latest'}</Badge>}
                        {isCurrent && <Badge tone="neutral">{isFa ? 'فعلی' : 'Current'}</Badge>}
                        {rel.direction === 'upgrade' && (
                          <Badge tone="emerald">
                            <ArrowUpCircle className="h-3 w-3" />
                            {isFa ? 'ارتقا' : 'Upgrade'}
                          </Badge>
                        )}
                        {rel.direction === 'downgrade' && (
                          <Badge tone="amber">
                            <ArrowDownCircle className="h-3 w-3" />
                            {isFa ? 'تنزل نسخه' : 'Downgrade'}
                          </Badge>
                        )}
                      </div>
                      {rel.published_at && (
                        <div dir="ltr" className="mt-0.5 font-mono text-[10px] text-inkMuted">
                          {rel.published_at.slice(0, 10)}
                        </div>
                      )}
                    </div>
                    {isSelected && <Check className="h-4 w-4 shrink-0 text-sky-500" />}
                  </button>
                );
              })}
              {(releasesQuery.data?.xray_releases ?? []).length === 0 && (
                <div className="py-6 text-center text-xs text-inkMuted">{t.noData}</div>
              )}
            </div>
          )}

          <div className="flex justify-end gap-2">
            <Button
              variant="secondary"
              onClick={() => {
                setXrayVersionModalOpen(false);
                setSelectedXrayRelease(null);
              }}
            >
              {t.cancel}
            </Button>
            <Button
              variant="primary"
              disabled={!selectedXrayRelease || versionApplying}
              onClick={handleApplyXrayVersion}
            >
              {versionApplying ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Shield className="h-3.5 w-3.5" />}
              {selectedXrayRelease
                ? isFa
                  ? `اعمال Xray ${selectedXrayRelease.tag_name}`
                  : `Apply Xray ${selectedXrayRelease.tag_name}`
                : isFa
                  ? 'یک نسخه انتخاب کنید'
                  : 'Select a version'}
            </Button>
          </div>
        </div>
      </Modal>

      <Modal open={restoreOpen} title={t.settings.restoreConfirmTitle} onClose={() => setRestoreOpen(false)}>
        <div className="space-y-4">
          <div className="flex items-start gap-2.5 rounded-md border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-700 dark:text-amber-300">
            <ArchiveRestore className="mt-0.5 h-4 w-4 shrink-0" />
            <div>
              <div className="font-semibold">{restoreFile?.name}</div>
              <p className="mt-1">{t.settings.restoreConfirmWarn}</p>
            </div>
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {t.settings.restorePassphraseOpt}
            </label>
            <Input
              type="password"
              value={restorePassphrase}
              onChange={(e) => setRestorePassphrase(e.target.value)}
            />
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setRestoreOpen(false)}>
              {t.cancel}
            </Button>
            <Button variant="primary" disabled={backupBusy || !restoreFile} onClick={handleConfirmQuickRestore}>
              {backupBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ArchiveRestore className="h-3.5 w-3.5" />}
              {t.settings.restoreBtn}
            </Button>
          </div>
        </div>
      </Modal>

      <Modal open={restartConfirmOpen} title={t.info.restartPanel} onClose={() => setRestartConfirmOpen(false)}>
        <div className="space-y-4">
          <p className="text-xs text-inkSecondary">{t.info.restartPanelConfirm}</p>
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setRestartConfirmOpen(false)}>
              {t.cancel}
            </Button>
            <Button variant="danger" onClick={handleConfirmRestartPanel}>
              <Power className="h-3.5 w-3.5" />
              {t.info.restartPanel}
            </Button>
          </div>
        </div>
      </Modal>
    </div>
  );
}
