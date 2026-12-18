import React, { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronUp,
  Clock,
  Copy,
  DownloadCloud,
  Eye,
  EyeOff,
  Loader2,
  Lock,
  Plus,
  RotateCw,
  Server,
  Terminal,
  Trash2,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { copyToClipboard } from '../lib/clipboard';
import { useI18n } from '../i18n/I18nContext';
import { formatBytes } from '../lib/utils';
import type { EnrollTokenResponse, NodeServer } from '../types';
import { Badge, Button, Card, Input, Modal } from '../components/ui/Primitives';
import { SegmentedControl } from '../components/ui/Controls';
import { NodePanelsTab } from '../components/NodePanelsTab';

type NodesTab = 'servers' | 'panels';

export function NodesPage() {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<NodesTab>('servers');

  const [enrollModalOpen, setEnrollModalOpen] = useState(false);
  const [nodeName, setNodeName] = useState('');
  const [enrollData, setEnrollData] = useState<EnrollTokenResponse | null>(null);
  const [remainingSec, setRemainingSec] = useState(0);
  const [copied, setCopied] = useState(false);
  const [enrollError, setEnrollError] = useState('');
  const [expandedNodeErr, setExpandedNodeErr] = useState<number | null>(null);
  const [expandedMtlsNode, setExpandedMtlsNode] = useState<number | null>(null);
  const [revealedFp, setRevealedFp] = useState<Record<number, boolean>>({});
  const [nodeActionFeedback, setNodeActionFeedback] = useState<{
    type: 'ok' | 'err';
    text: string;
  } | null>(null);

  const nodesQuery = useQuery({
    queryKey: ['nodes'],
    queryFn: api.listNodes,
    refetchInterval: 10000,
  });

  const nodePanelsQuery = useQuery({
    queryKey: ['node-panels'],
    queryFn: api.listNodePanels,
    refetchInterval: 15000,
  });

  const createTokenMutation = useMutation({
    mutationFn: api.createEnrollToken,
    onSuccess: (res) => {
      setEnrollData(res);
      setEnrollError('');
    },
    onError: (err) =>
      setEnrollError(err instanceof ApiError ? err.message : 'Failed to generate token'),
  });

  const deleteNodeMutation = useMutation({
    mutationFn: api.deleteNode,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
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

  useEffect(() => {
    if (!enrollData) {
      setRemainingSec(0);
      return;
    }
    const updateCountdown = () => {
      const diff = Math.max(
        0,
        Math.floor((new Date(enrollData.expires_at).getTime() - Date.now()) / 1000),
      );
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
  const vpnNodes = useMemo(
    () => allNodes.filter((n) => n.node_role !== 'mixel'),
    [allNodes],
  );
  const isNodeOutdated = (n: NodeServer) =>
    Boolean(
      masterVersion &&
        !masterVersion.includes('-dev') &&
        n.agent_version &&
        n.agent_version !== masterVersion,
    );
  const outdatedOnlineCount = useMemo(
    () => vpnNodes.filter((n) => n.status === 'online' && isNodeOutdated(n)).length,
    [vpnNodes, masterVersion],
  );

  const openEnrollModal = () => {
    setNodeName('');
    setEnrollData(null);
    setEnrollError('');
    setEnrollModalOpen(true);
  };

  const renderNodeCard = (node: NodeServer) => {
    const expanded = expandedNodeErr === node.id;
    const mtlsOpen = expandedMtlsNode === node.id;
    const fpVisible = Boolean(revealedFp[node.id]);
    const outdated = isNodeOutdated(node);
    const upStatus = node.update_status || '';
    const isUpdating =
      upStatus === 'downloading' || upStatus === 'verifying' || upStatus === 'restarting';
    const maskedFp = node.cert_fingerprint
      ? `${node.cert_fingerprint.slice(0, 6)}••••••••••••${node.cert_fingerprint.slice(-4)}`
      : '-';

    return (
      <Card key={node.id} className="p-5">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-2xl border border-accent/25 bg-accent/10 text-accent">
              <Server className="h-4 w-4" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-sm font-semibold text-ink">{node.name}</span>
                <Badge tone="blue">{t.info.roleNodeServer}</Badge>
                {upStatus === 'downloading' && (
                  <Badge tone="amber">{t.nodes.updatingBadge}</Badge>
                )}
                {upStatus === 'verifying' && (
                  <Badge tone="amber">{t.info.updateVerifying}</Badge>
                )}
                {upStatus === 'restarting' && (
                  <Badge tone="blue">{t.nodes.restartingBadge}</Badge>
                )}
                {upStatus === 'failed' && <Badge tone="rose">{t.info.updateFailed}</Badge>}
                {!isUpdating && outdated && (
                  <Badge tone="amber">
                    {t.nodes.updateAvailable}: {node.agent_version} → {masterVersion}
                  </Badge>
                )}
              </div>
              <div dir="ltr" className="mt-0.5 font-mono text-xs text-inkMuted tabular-nums">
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

        <div className="mt-4 grid grid-cols-3 gap-2 rounded-2xl border border-hairline bg-subtle p-3 text-xs">
          <div>
            <div className="text-[11px] text-inkMuted">{t.info.cpu}</div>
            <div dir="ltr" className="mt-0.5 font-mono font-semibold text-ink tabular-nums">
              {Math.round(node.cpu_usage)}%
            </div>
          </div>
          <div>
            <div className="text-[11px] text-inkMuted">{t.info.ram}</div>
            <div dir="ltr" className="mt-0.5 font-mono font-semibold text-ink tabular-nums">
              {Math.round(node.ram_usage)}%
            </div>
          </div>
          <div>
            <div className="text-[11px] text-inkMuted">{t.info.netSpeed}</div>
            <div dir="ltr" className="mt-0.5 font-mono text-[11px] font-semibold text-inkSecondary tabular-nums">
              ↓{formatBytes(node.net_rx_rate)}/s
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
          <div className="mt-3.5 flex flex-wrap items-center gap-2">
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

        <div className="mt-3 space-y-2">
          <button
            type="button"
            onClick={() => setExpandedMtlsNode(mtlsOpen ? null : node.id)}
            className="flex w-full items-center justify-between rounded-2xl border border-hairline bg-subtle px-3.5 py-2 text-xs text-inkSecondary transition-colors hover:border-hairlineHover hover:text-ink"
          >
            <span className="flex items-center gap-1.5">
              <Lock className="h-3.5 w-3.5 text-accent" />
              {t.nodes.mtlsDetails}
            </span>
            {mtlsOpen ? (
              <ChevronUp className="h-3.5 w-3.5" />
            ) : (
              <ChevronDown className="h-3.5 w-3.5" />
            )}
          </button>
          {mtlsOpen && (
            <div className="space-y-2 rounded-2xl border border-hairline bg-panel p-3 text-[11px]">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-inkMuted">{t.nodes.fingerprint}</span>
                <div className="flex items-center gap-1.5">
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() =>
                      setRevealedFp((prev) => ({ ...prev, [node.id]: !prev[node.id] }))
                    }
                  >
                    {fpVisible ? (
                      <EyeOff className="h-3.5 w-3.5" />
                    ) : (
                      <Eye className="h-3.5 w-3.5" />
                    )}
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
              <div dir="ltr" className="break-all font-mono text-accent">
                {fpVisible ? node.cert_fingerprint || '-' : maskedFp}
              </div>
            </div>
          )}

          <button
            type="button"
            onClick={() => setExpandedNodeErr(expanded ? null : node.id)}
            className="flex w-full items-center justify-between rounded-2xl border border-hairline bg-subtle px-3.5 py-2 text-xs text-inkSecondary transition-colors hover:border-hairlineHover hover:text-ink"
          >
            <span className="flex items-center gap-1.5">
              <AlertTriangle
                className={`h-3.5 w-3.5 ${
                  node.error_logs.length > 0 ? 'text-amber-500' : 'text-inkMuted'
                }`}
              />
              {t.info.errorLogs} ({node.error_logs.length})
            </span>
            {expanded ? (
              <ChevronUp className="h-3.5 w-3.5" />
            ) : (
              <ChevronDown className="h-3.5 w-3.5" />
            )}
          </button>
          {expanded && (
            <div
              dir="ltr"
              className="max-h-28 overflow-y-auto rounded-2xl border border-hairline bg-panel p-2.5 font-mono text-[11px] text-inkSecondary"
            >
              {node.error_logs.length === 0 ? (
                <div className="text-inkMuted">{t.info.noErrors}</div>
              ) : (
                node.error_logs.map((line, idx) => (
                  <div
                    key={idx}
                    className="border-b border-hairline py-1 break-all last:border-0"
                  >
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
        <h1 className="text-xl font-semibold tracking-tight text-ink">{t.nodes.title}</h1>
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
            <Button size="sm" onClick={openEnrollModal}>
              <Plus className="h-3.5 w-3.5" />
              {t.nodes.addNode}
            </Button>
          )}
        </div>
      </div>

      {nodeActionFeedback && (
        <div
          className={
            nodeActionFeedback.type === 'ok'
              ? 'rounded-2xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-700 dark:text-emerald-300'
              : 'rounded-2xl border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-600 dark:text-rose-400'
          }
        >
          {nodeActionFeedback.text}
        </div>
      )}

      <SegmentedControl<NodesTab>
        value={tab}
        onChange={setTab}
        options={[
          {
            value: 'servers',
            label: `${t.nodes.tabServers} (${vpnNodes.length})`,
          },
          {
            value: 'panels',
            label: `${t.nodes.tabPanels} (${(nodePanelsQuery.data?.panels ?? []).length})`,
          },
        ]}
      />

      {tab === 'servers' && (
        <div className="grid gap-4 md:grid-cols-2">
          {vpnNodes.map((node) => renderNodeCard(node))}
          {vpnNodes.length === 0 && (
            <Card className="col-span-full p-10 text-center text-xs text-inkMuted">
              {t.info.noNodes}
            </Card>
          )}
        </div>
      )}

      {tab === 'panels' && <NodePanelsTab />}

      <Modal
        open={enrollModalOpen}
        title={t.nodes.enrollTitle}
        onClose={() => setEnrollModalOpen(false)}
      >
        <div className="space-y-4">
          <p className="text-xs text-inkMuted">{t.nodes.enrollDesc}</p>

          {!enrollData ? (
            <form
              onSubmit={(e: React.FormEvent) => {
                e.preventDefault();
                createTokenMutation.mutate({
                  node_name: nodeName.trim(),
                  target_type: 'node_mix',
                });
              }}
              className="space-y-4"
            >
              <div>
                <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                  {t.nodes.nodeName}
                </label>
                <Input
                  required
                  dir="ltr"
                  value={nodeName}
                  onChange={(e) => setNodeName(e.target.value)}
                  placeholder={t.nodes.nodeNamePlaceholder}
                />
              </div>
              {enrollError && (
                <div className="rounded-2xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-xs text-rose-600 dark:text-rose-400">
                  {enrollError}
                </div>
              )}
              <div className="flex justify-end gap-2">
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() => setEnrollModalOpen(false)}
                >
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
              <div className="flex items-center justify-between rounded-2xl border border-hairline bg-subtle px-3.5 py-2.5 text-xs">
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
                  className="rounded-2xl border border-hairline bg-panel p-3.5 font-mono text-xs text-accent break-all"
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
    </div>
  );
}
