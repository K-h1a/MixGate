import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  ChevronDown,
  ChevronUp,
  Clock,
  Cpu,
  Globe,
  HardDrive,
  MemoryStick,
  Network,
  RefreshCw,
  Server,
  Shield,
  Sparkles,
  Trash2,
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
import { api } from '../lib/api';
import { useI18n } from '../i18n/I18nContext';
import { useTheme } from '../theme/ThemeContext';
import { formatBytes } from '../lib/utils';
import type { NodeServer, TunnelItem } from '../types';
import { Badge, Button, Card } from '../components/ui/Primitives';
import { AutoConfigModal } from '../components/AutoConfigModal';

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
  if (days > 0) return `${days}d ${hours}h`;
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

export function InfoPage() {
  const { t } = useI18n();
  const { theme } = useTheme();
  const [expandedNode, setExpandedNode] = useState<number | null>(null);
  const [autoConfigOpen, setAutoConfigOpen] = useState(false);

  const infoQuery = useQuery({
    queryKey: ['dashboard-info'],
    queryFn: api.dashboardInfo,
    refetchInterval: 10000,
  });

  const data = infoQuery.data;
  const chartData = useMemo(
    () =>
      (data?.traffic_timeline ?? []).map((pt) => ({
        time: formatLocalTime(pt.timestamp),
        rxKB: Number((pt.rx_bytes / 1024).toFixed(1)),
        txKB: Number((pt.tx_bytes / 1024).toFixed(1)),
      })),
    [data?.traffic_timeline],
  );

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
          <div>
            {t.info.lastSeen}:{' '}
            <span dir="ltr" className="font-mono text-inkSecondary">
              {node.last_seen ? formatLocalTime(node.last_seen) : t.info.never}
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
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-ink">{t.info.title}</h1>
          <p className="mt-0.5 text-xs text-inkMuted">{t.info.subtitle}</p>
        </div>
        <div className="flex items-center gap-2">
          <Button size="sm" onClick={() => setAutoConfigOpen(true)}>
            <Sparkles className="h-3.5 w-3.5" />
            {t.autoconfig.button}
          </Button>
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

      <Card className="p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-ink">{t.info.trafficChartTitle}</h2>
          <div className="flex items-center gap-4 text-xs text-inkMuted">
            <span className="flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-full bg-[#10b981]" />
              {t.info.rxRate} (KB/s)
            </span>
            <span className="flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-full bg-[#38bdf8]" />
              {t.info.txRate} (KB/s)
            </span>
          </div>
        </div>
        <div dir="ltr" className="h-60 w-full">
          {chartData.length > 0 ? (
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={chartData}>
                <defs>
                  <linearGradient id="rxGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#10b981" stopOpacity={0.28} />
                    <stop offset="95%" stopColor="#10b981" stopOpacity={0.02} />
                  </linearGradient>
                  <linearGradient id="txGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#38bdf8" stopOpacity={0.28} />
                    <stop offset="95%" stopColor="#38bdf8" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke={isDark ? '#27272a' : '#e4e4e7'} />
                <XAxis dataKey="time" stroke="#71717a" fontSize={11} minTickGap={24} />
                <YAxis stroke="#71717a" fontSize={11} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: isDark ? '#18181b' : '#ffffff',
                    borderColor: isDark ? '#27272a' : '#e4e4e7',
                    color: isDark ? '#f4f4f5' : '#09090b',
                    borderRadius: '0.5rem',
                    fontSize: '12px',
                  }}
                />
                <Area
                  type="linear"
                  dataKey="rxKB"
                  name={`${t.info.rxRate} (KB/s)`}
                  stroke="#10b981"
                  strokeWidth={2}
                  fill="url(#rxGrad)"
                  isAnimationActive={false}
                />
                <Area
                  type="linear"
                  dataKey="txKB"
                  name={`${t.info.txRate} (KB/s)`}
                  stroke="#38bdf8"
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

      <AutoConfigModal open={autoConfigOpen} onClose={() => setAutoConfigOpen(false)} />
    </div>
  );
}
