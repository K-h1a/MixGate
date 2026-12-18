import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  ChevronDown,
  ChevronUp,
  Cpu,
  Globe,
  HardDrive,
  MemoryStick,
  Network,
  RefreshCw,
  Server,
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
import { Badge, Button, Card } from '../components/ui/Primitives';
import { AutoConfigModal } from '../components/AutoConfigModal';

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
  const chartData = (data?.traffic_timeline ?? []).map((pt) => ({
    time: pt.timestamp.slice(11, 19),
    rxKB: Math.round(pt.rx_bytes / 1024),
    txKB: Math.round(pt.tx_bytes / 1024),
  }));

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
      tone: 'text-teal-600 dark:text-teal-400 bg-teal-500/10 border-teal-500/25',
    },
  ];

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
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-ink">{t.info.trafficChartTitle}</h2>
          <div className="flex items-center gap-4 text-xs text-inkMuted">
            <span className="flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-emerald-500" />
              {t.info.rxRate} (KB/s)
            </span>
            <span className="flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-teal-500" />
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
                    <stop offset="5%" stopColor="#10b981" stopOpacity={0.25} />
                    <stop offset="95%" stopColor="#10b981" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="txGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#14b8a6" stopOpacity={0.2} />
                    <stop offset="95%" stopColor="#14b8a6" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke={isDark ? '#27272a' : '#e4e4e7'} />
                <XAxis dataKey="time" stroke={isDark ? '#71717a' : '#71717a'} fontSize={11} />
                <YAxis stroke={isDark ? '#71717a' : '#71717a'} fontSize={11} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: isDark ? '#18181b' : '#ffffff',
                    borderColor: isDark ? '#27272a' : '#e4e4e7',
                    color: isDark ? '#f4f4f5' : '#09090b',
                    borderRadius: '0.5rem',
                    fontSize: '12px',
                  }}
                />
                <Area type="monotone" dataKey="rxKB" name="RX KB/s" stroke="#10b981" fill="url(#rxGrad)" />
                <Area type="monotone" dataKey="txKB" name="TX KB/s" stroke="#14b8a6" fill="url(#txGrad)" />
              </AreaChart>
            </ResponsiveContainer>
          ) : (
            <div className="flex h-full items-center justify-center text-xs text-inkMuted">
              {t.noData}
            </div>
          )}
        </div>
      </Card>

      {(data?.tunnels ?? []).length > 0 && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-ink">{t.info.tunnelsHealthTitle}</h2>
            <div className="flex items-center gap-1.5">
              <Badge tone="emerald">
                {(data?.tunnels ?? []).filter((x) => x.status === 'up').length} {t.info.statusUp}
              </Badge>
              <Badge tone="amber">
                {(data?.tunnels ?? []).filter((x) => x.status === 'degraded').length} {t.info.statusDegraded}
              </Badge>
              <Badge tone="rose">
                {(data?.tunnels ?? []).filter((x) => x.status === 'down').length} {t.info.statusDown}
              </Badge>
            </div>
          </div>

          <div className="grid gap-3 md:grid-cols-2">
            {(data?.tunnels ?? []).map((tun) => {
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
                    <div className="flex items-center gap-2">
                      <Network className="h-4 w-4 text-emerald-500" />
                      <span className="text-xs font-semibold text-ink">{tun.name}</span>
                      <Badge tone="neutral">{tun.mode}</Badge>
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

      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-ink">{t.info.serverHealthTitle}</h2>
          <Badge tone="emerald">
            {data?.online_nodes ?? 0} / {data?.total_nodes ?? 0} {t.online}
          </Badge>
        </div>

        {(data?.nodes ?? []).length === 0 ? (
          <Card className="p-8 text-center text-xs text-inkMuted">{t.info.noNodes}</Card>
        ) : (
          <div className="grid gap-3.5 md:grid-cols-2">
            {(data?.nodes ?? []).map((node) => {
              const expanded = expandedNode === node.id;
              const isMixel = node.node_role === 'mixel';
              return (
                <Card key={node.id} className="p-4">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <div
                        className={`flex h-9 w-9 items-center justify-center rounded-md border border-hairline bg-subtle ${
                          isMixel
                            ? 'text-amber-600 dark:text-amber-400'
                            : 'text-emerald-600 dark:text-emerald-400'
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
                          {node.host} {node.agent_version ? `· ${node.agent_version}` : ''}
                        </div>
                      </div>
                    </div>
                    <Badge tone={node.status === 'online' ? 'emerald' : 'rose'}>
                      {node.status === 'online' ? t.online : t.offline}
                    </Badge>
                  </div>

                  <div className="mt-3.5 grid gap-2.5 sm:grid-cols-3">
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
                      <Meter label="" value={node.ram_usage} color="bg-teal-500" />
                    </div>
                    <div className="rounded-md border border-hairline bg-subtle p-2.5">
                      <div className="mb-1 flex items-center gap-1 text-[11px] text-inkMuted">
                        <HardDrive className="h-3 w-3" /> {t.info.disk}
                      </div>
                      <Meter label="" value={node.disk_usage} color="bg-amber-500" />
                    </div>
                  </div>

                  <div className="mt-3.5 flex flex-wrap items-center justify-between gap-2 border-t border-hairline pt-2.5 text-xs text-inkMuted">
                    <div dir="ltr" className="font-mono">
                      ↓ {formatBytes(node.net_rx_rate)}/s · ↑ {formatBytes(node.net_tx_rate)}/s
                    </div>
                    <div>
                      {isMixel ? t.info.activeTunnels : t.info.activeClients}:{' '}
                      <span className="font-mono font-semibold text-ink">
                        {isMixel ? node.active_tunnels : node.active_clients}
                      </span>
                    </div>
                    <div>
                      {t.info.lastSeen}:{' '}
                      <span dir="ltr" className="font-mono text-inkSecondary">
                        {node.last_seen ? new Date(node.last_seen).toLocaleTimeString() : t.info.never}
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
                          className={`h-3.5 w-3.5 ${node.error_logs.length > 0 ? 'text-amber-500' : 'text-inkMuted'}`}
                        />
                        {t.info.errorLogs} ({node.error_logs.length})
                      </span>
                      {expanded ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                    </button>
                    {expanded && (
                      <div
                        dir="ltr"
                        className="mt-2 max-h-36 overflow-y-auto rounded-md border border-hairline bg-panel p-2.5 font-mono text-[11px] text-inkSecondary"
                      >
                        {node.error_logs.length === 0 ? (
                          <div className="text-inkMuted">{t.info.noErrors}</div>
                        ) : (
                          node.error_logs.map((line, i) => (
                            <div key={i} className="border-b border-hairline py-1 last:border-0">
                              {line}
                            </div>
                          ))
                        )}
                      </div>
                    )}
                  </div>
                </Card>
              );
            })}
          </div>
        )}
      </div>

      {(data?.node_panels ?? []).length > 0 && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-ink">{t.info.nodePanelsTitle}</h2>
            <Badge tone="emerald">
              {(data?.node_panels ?? []).filter((p) => p.status === 'online').length} /{' '}
              {(data?.node_panels ?? []).length} {t.online}
            </Badge>
          </div>

          <div className="grid gap-3.5 md:grid-cols-2">
            {(data?.node_panels ?? []).map((panel) => {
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
                            ? 'text-teal-600 dark:text-teal-400'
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
                      <Meter label="" value={panel.ram_usage} color="bg-teal-500" />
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
                        {panel.last_seen ? new Date(panel.last_seen).toLocaleTimeString() : t.info.never}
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
