import React, { useMemo, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  ArrowRight,
  ArrowRightLeft,
  CheckCircle2,
  CheckSquare,
  Database,
  Globe,
  Loader2,
  Server,
  Square,
  Upload,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { useI18n } from '../i18n/I18nContext';
import { cn, formatBytes } from '../lib/utils';
import type {
  MigrationConflictPolicy,
  MigrationExecuteReport,
  MigrationImportMode,
  MigrationPreviewResponse,
  MigrationSourcePanel,
} from '../types';
import { Badge, Button, Card, Input } from '../components/ui/Primitives';
import { Select } from '../components/ui/Select';
import { Switch } from '../components/ui/Controls';

export function MigrationPage() {
  const { t } = useI18n();
  const queryClient = useQueryClient();

  const [step, setStep] = useState<1 | 2 | 3>(1);
  const [sourcePanel, setSourcePanel] = useState<MigrationSourcePanel>('3xui');
  const [sourceMode, setSourceMode] = useState<'file' | 'api'>('file');
  const [uploadFile, setUploadFile] = useState<File | null>(null);

  const [selectedNodePanelId, setSelectedNodePanelId] = useState('');
  const [apiUrl, setApiUrl] = useState('');
  const [apiBasePath, setApiBasePath] = useState('');
  const [apiToken, setApiToken] = useState('');
  const [apiUsername, setApiUsername] = useState('');
  const [apiPassword, setApiPassword] = useState('');
  const [insecureTls, setInsecureTls] = useState(false);

  const [targetNodeIds, setTargetNodeIds] = useState<number[]>([]);
  const [importMode, setImportMode] = useState<MigrationImportMode>('inbounds_and_clients');
  const [targetInboundIds, setTargetInboundIds] = useState<number[]>([]);
  const [conflictPolicy, setConflictPolicy] = useState<MigrationConflictPolicy>('skip');
  const [groupId, setGroupId] = useState('');
  const [createGroupName, setCreateGroupName] = useState('');

  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');
  const [preview, setPreview] = useState<MigrationPreviewResponse | null>(null);
  const [report, setReport] = useState<MigrationExecuteReport | null>(null);

  const nodesQuery = useQuery({ queryKey: ['nodes'], queryFn: api.listNodes });
  const inboundsQuery = useQuery({ queryKey: ['inbounds'], queryFn: () => api.listInbounds() });
  const groupsQuery = useQuery({ queryKey: ['client-groups'], queryFn: api.listClientGroups });
  const nodePanelsQuery = useQuery({ queryKey: ['node-panels'], queryFn: api.listNodePanels });

  const vpnNodes = useMemo(
    () => (nodesQuery.data?.nodes ?? []).filter((n) => n.node_role !== 'mixel'),
    [nodesQuery.data],
  );
  const inbounds = inboundsQuery.data?.inbounds ?? [];
  const groups = groupsQuery.data?.groups ?? [];
  const connected3xuiPanels = useMemo(
    () => (nodePanelsQuery.data?.panels ?? []).filter((p) => p.panel_type === '3xui'),
    [nodePanelsQuery.data],
  );

  const supportsLiveApi =
    sourcePanel === '3xui' || sourcePanel === 'marzban' || sourcePanel === 'pasarguard';

  const toggleTargetNode = (id: number) => {
    setTargetNodeIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const toggleTargetInbound = (id: number) => {
    setTargetInboundIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const handleRunPreview = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg('');
    setBusy(true);
    try {
      let res: MigrationPreviewResponse;
      if (sourceMode === 'file' || !supportsLiveApi) {
        if (!uploadFile) {
          setErrorMsg('Please select an export or database file.');
          setBusy(false);
          return;
        }
        res = await api.migrationPreviewFile(sourcePanel, uploadFile);
      } else {
        res = await api.migrationPreviewLive({
          source_panel: sourcePanel,
          node_panel_id: selectedNodePanelId ? Number(selectedNodePanelId) : undefined,
          base_url: apiUrl.trim() || undefined,
          base_path: apiBasePath.trim() || undefined,
          token: apiToken.trim() || undefined,
          username: apiUsername.trim() || undefined,
          password: apiPassword || undefined,
          insecure_tls: insecureTls,
        });
      }
      setPreview(res);
      if (targetNodeIds.length === 0 && vpnNodes.length > 0) {
        setTargetNodeIds([vpnNodes[0].id]);
      }
      if (res.inbounds.length === 0 && inbounds.length > 0) {
        setImportMode('clients_only');
        setTargetInboundIds([inbounds[0].id]);
      } else {
        setImportMode('inbounds_and_clients');
      }
      setStep(2);
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Preview failed');
    } finally {
      setBusy(false);
    }
  };

  const handleExecute = async () => {
    if (!preview) return;
    setErrorMsg('');
    setBusy(true);
    try {
      const res = await api.migrationExecute({
        preview_id: preview.preview_id,
        target_node_ids: targetNodeIds,
        import_mode: importMode,
        target_inbound_ids: targetInboundIds,
        conflict_policy: conflictPolicy,
        group_id: groupId ? Number(groupId) : null,
        create_group_name: !groupId ? createGroupName.trim() || undefined : undefined,
      });
      setReport(res.report);
      setStep(3);
      queryClient.invalidateQueries({ queryKey: ['inbounds'] });
      queryClient.invalidateQueries({ queryKey: ['clients'] });
      queryClient.invalidateQueries({ queryKey: ['client-groups'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Migration execution failed');
    } finally {
      setBusy(false);
    }
  };

  const resetWizard = () => {
    setStep(1);
    setPreview(null);
    setReport(null);
    setUploadFile(null);
    setErrorMsg('');
  };

  const sourceCards: { id: MigrationSourcePanel; label: string; badge: string }[] = [
    { id: '3xui', label: t.migration.src3xui, badge: 'SQLite / API' },
    { id: 'pasarguard', label: t.migration.srcPasarGuard, badge: 'SQLite / JSON / API' },
    { id: 'marzban', label: t.migration.srcMarzban, badge: 'SQLite / JSON / API' },
    { id: 'hiddify', label: t.migration.srcHiddify, badge: 'JSON' },
    { id: 'generic', label: t.migration.srcGeneric, badge: 'JSON / CSV' },
  ];

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-ink">{t.migration.title}</h1>
        <p className="mt-0.5 text-xs text-inkMuted">{t.migration.subtitle}</p>
      </div>

      <div className="grid gap-2 sm:grid-cols-3">
        {[
          { num: 1, label: t.migration.step1 },
          { num: 2, label: t.migration.step2 },
          { num: 3, label: t.migration.step3 },
        ].map((s) => (
          <div
            key={s.num}
            className={cn(
              'flex items-center gap-2 rounded-lg border px-3.5 py-2.5 text-xs font-medium',
              step === s.num
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                : step > s.num
                  ? 'border-hairline bg-subtle text-ink'
                  : 'border-hairline bg-surface text-inkMuted',
            )}
          >
            {step > s.num ? (
              <CheckCircle2 className="h-4 w-4 text-emerald-500" />
            ) : (
              <ArrowRightLeft className="h-3.5 w-3.5" />
            )}
            <span>{s.label}</span>
          </div>
        ))}
      </div>

      {errorMsg && (
        <div className="flex items-start gap-2 rounded-md border border-rose-500/35 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-600 dark:text-rose-400">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {step === 1 && (
        <Card className="p-5">
          <form onSubmit={handleRunPreview} className="space-y-5">
            <div className="space-y-2">
              <label className="block text-xs font-medium text-inkSecondary">
                {t.migration.sourcePanel}
              </label>
              <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                {sourceCards.map((sc) => (
                  <button
                    key={sc.id}
                    type="button"
                    onClick={() => {
                      setSourcePanel(sc.id);
                      if (sc.id === 'hiddify' || sc.id === 'generic') {
                        setSourceMode('file');
                      }
                    }}
                    className={cn(
                      'flex flex-col items-start gap-1.5 rounded-lg border p-3 text-start transition-colors',
                      sourcePanel === sc.id
                        ? 'border-emerald-500/50 bg-emerald-500/10 text-ink'
                        : 'border-hairline bg-subtle text-inkSecondary hover:border-hairlineHover hover:text-ink',
                    )}
                  >
                    <div className="flex w-full items-center justify-between gap-2">
                      <Database className="h-4 w-4 text-emerald-500" />
                      <Badge tone={sourcePanel === sc.id ? 'emerald' : 'neutral'}>{sc.badge}</Badge>
                    </div>
                    <span className="text-xs font-semibold">{sc.label}</span>
                  </button>
                ))}
              </div>
            </div>

            {supportsLiveApi && (
              <div className="space-y-2">
                <label className="block text-xs font-medium text-inkSecondary">
                  {t.migration.inputMethod}
                </label>
                <div className="flex flex-wrap gap-2">
                  <Button
                    type="button"
                    size="sm"
                    variant={sourceMode === 'file' ? 'primary' : 'secondary'}
                    onClick={() => setSourceMode('file')}
                  >
                    <Upload className="h-3.5 w-3.5" />
                    {t.migration.modeFile}
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant={sourceMode === 'api' ? 'primary' : 'secondary'}
                    onClick={() => setSourceMode('api')}
                  >
                    <Globe className="h-3.5 w-3.5" />
                    {t.migration.modeLiveApi}
                  </Button>
                </div>
              </div>
            )}

            {sourceMode === 'file' || !supportsLiveApi ? (
              <div className="rounded-lg border border-dashed border-hairlineHover bg-subtle p-5 text-center space-y-2">
                <Upload className="mx-auto h-6 w-6 text-emerald-500" />
                <div className="text-xs font-medium text-ink">{t.migration.uploadFile}</div>
                <input
                  type="file"
                  accept=".db,.sqlite,.sqlite3,.json,.csv"
                  onChange={(e) => setUploadFile(e.target.files?.[0] ?? null)}
                  className="mx-auto block text-xs text-inkSecondary file:me-3 file:rounded-md file:border file:border-hairline file:bg-surface file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-ink hover:file:border-hairlineHover"
                />
                {uploadFile && (
                  <div dir="ltr" className="font-mono text-[11px] text-emerald-600 dark:text-emerald-400">
                    {uploadFile.name} ({formatBytes(uploadFile.size)})
                  </div>
                )}
              </div>
            ) : (
              <div className="space-y-4 rounded-lg border border-hairline bg-subtle p-4">
                {sourcePanel === '3xui' && connected3xuiPanels.length > 0 && (
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.migration.connected3xuiPanel}
                    </label>
                    <Select
                      value={selectedNodePanelId}
                      onChange={setSelectedNodePanelId}
                      options={[
                        { value: '', label: t.migration.manualCredentials },
                        ...connected3xuiPanels.map((p) => ({
                          value: String(p.id),
                          label: `${p.name} (${p.base_url})`,
                        })),
                      ]}
                    />
                  </div>
                )}

                {(!selectedNodePanelId || sourcePanel !== '3xui') && (
                  <div className="space-y-3">
                    <div className="grid gap-3 sm:grid-cols-2">
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">
                          {t.migration.apiUrl}
                        </label>
                        <Input
                          dir="ltr"
                          value={apiUrl}
                          onChange={(e) => setApiUrl(e.target.value)}
                          placeholder="https://panel.example.com:8000"
                        />
                      </div>
                      {sourcePanel === '3xui' && (
                        <div>
                          <label className="mb-1 block text-xs font-medium text-inkSecondary">
                            {t.migration.apiBasePath}
                          </label>
                          <Input
                            dir="ltr"
                            value={apiBasePath}
                            onChange={(e) => setApiBasePath(e.target.value)}
                            placeholder="/secret"
                          />
                        </div>
                      )}
                    </div>

                    {sourcePanel === '3xui' && (
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">
                          {t.migration.apiToken}
                        </label>
                        <Input
                          dir="ltr"
                          type="password"
                          value={apiToken}
                          onChange={(e) => setApiToken(e.target.value)}
                          placeholder="Bearer token (leave empty to use username/password)"
                        />
                      </div>
                    )}

                    <div className="grid gap-3 sm:grid-cols-2">
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">
                          {t.migration.apiUsername}
                        </label>
                        <Input
                          dir="ltr"
                          value={apiUsername}
                          onChange={(e) => setApiUsername(e.target.value)}
                        />
                      </div>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">
                          {t.migration.apiPassword}
                        </label>
                        <Input
                          dir="ltr"
                          type="password"
                          value={apiPassword}
                          onChange={(e) => setApiPassword(e.target.value)}
                        />
                      </div>
                    </div>

                    <Switch
                      checked={insecureTls}
                      onChange={setInsecureTls}
                      label={t.migration.insecureTls}
                    />
                  </div>
                )}
              </div>
            )}

            <div className="flex justify-end">
              <Button type="submit" disabled={busy}>
                {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <ArrowRight className="h-4 w-4 rtl:rotate-180" />}
                {busy ? t.migration.scanning : t.migration.previewBtn}
              </Button>
            </div>
          </form>
        </Card>
      )}

      {step === 2 && preview && (
        <div className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <Card className="p-3.5">
              <div className="text-[11px] text-inkMuted">{t.migration.detectedInbounds}</div>
              <div dir="ltr" className="mt-1 font-mono text-2xl font-semibold text-ink">
                {preview.stats.inbound_count}
              </div>
            </Card>
            <Card className="p-3.5">
              <div className="text-[11px] text-inkMuted">{t.migration.detectedClients}</div>
              <div dir="ltr" className="mt-1 font-mono text-2xl font-semibold text-emerald-600 dark:text-emerald-400">
                {preview.stats.client_count}
              </div>
            </Card>
            <Card className="p-3.5">
              <div className="text-[11px] text-inkMuted">{t.migration.existingConflicts}</div>
              <div dir="ltr" className="mt-1 font-mono text-2xl font-semibold text-amber-600 dark:text-amber-400">
                {preview.existing_conflicts}
              </div>
            </Card>
            <Card className="p-3.5">
              <div className="text-[11px] text-inkMuted">{t.migration.orphanedTraffic}</div>
              <div dir="ltr" className="mt-1 font-mono text-2xl font-semibold text-inkSecondary">
                {preview.stats.orphaned_traffic_rows}
              </div>
            </Card>
          </div>

          {preview.warnings.length > 0 && (
            <Card className="border-amber-500/35 bg-amber-500/5 p-3.5 text-xs text-amber-700 dark:text-amber-300 space-y-1">
              {preview.warnings.map((w, i) => (
                <div key={i} className="flex items-start gap-2">
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                  <span>{w}</span>
                </div>
              ))}
            </Card>
          )}

          <Card className="p-5 space-y-4">
            <div className="grid gap-4 md:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.migration.importMode}
                </label>
                <Select
                  value={importMode}
                  onChange={(v) => setImportMode(v as MigrationImportMode)}
                  options={[
                    { value: 'inbounds_and_clients', label: t.migration.modeInboundsAndClients },
                    { value: 'clients_only', label: t.migration.modeClientsOnly },
                  ]}
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.migration.conflictPolicy}
                </label>
                <Select
                  value={conflictPolicy}
                  onChange={(v) => setConflictPolicy(v as MigrationConflictPolicy)}
                  options={[
                    { value: 'skip', label: t.migration.policySkip },
                    { value: 'merge', label: t.migration.policyMerge },
                    { value: 'overwrite', label: t.migration.policyOverwrite },
                  ]}
                />
              </div>
            </div>

            {importMode === 'inbounds_and_clients' ? (
              <div>
                <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                  {t.migration.targetNodes}
                </label>
                <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                  {vpnNodes.map((n) => {
                    const checked = targetNodeIds.includes(n.id);
                    return (
                      <button
                        key={n.id}
                        type="button"
                        onClick={() => toggleTargetNode(n.id)}
                        className={cn(
                          'flex items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs transition-colors',
                          checked
                            ? 'border-emerald-500/45 bg-emerald-500/10 text-ink'
                            : 'border-hairline bg-subtle text-inkSecondary hover:border-hairlineHover',
                        )}
                      >
                        <span className="flex items-center gap-2 truncate">
                          {checked ? (
                            <CheckSquare className="h-3.5 w-3.5 text-emerald-500" />
                          ) : (
                            <Square className="h-3.5 w-3.5 text-inkMuted" />
                          )}
                          <Server className="h-3.5 w-3.5 text-emerald-500" />
                          <span className="truncate font-medium">{n.name}</span>
                        </span>
                        <Badge tone={n.status === 'online' ? 'emerald' : 'rose'}>
                          {n.status === 'online' ? t.online : t.offline}
                        </Badge>
                      </button>
                    );
                  })}
                </div>
              </div>
            ) : (
              <div>
                <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                  {t.migration.targetInbounds}
                </label>
                <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                  {inbounds.map((inb) => {
                    const checked = targetInboundIds.includes(inb.id);
                    return (
                      <button
                        key={inb.id}
                        type="button"
                        onClick={() => toggleTargetInbound(inb.id)}
                        className={cn(
                          'flex items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs transition-colors',
                          checked
                            ? 'border-emerald-500/45 bg-emerald-500/10 text-ink'
                            : 'border-hairline bg-subtle text-inkSecondary hover:border-hairlineHover',
                        )}
                      >
                        <span className="flex items-center gap-2 truncate">
                          {checked ? (
                            <CheckSquare className="h-3.5 w-3.5 text-emerald-500" />
                          ) : (
                            <Square className="h-3.5 w-3.5 text-inkMuted" />
                          )}
                          <span className="truncate font-medium">{inb.tag}</span>
                        </span>
                        <Badge tone="neutral">{inb.protocol.toUpperCase()}</Badge>
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            <div className="grid gap-3 md:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.migration.assignGroup}
                </label>
                <Select
                  value={groupId}
                  onChange={setGroupId}
                  options={[
                    { value: '', label: t.clients.noGroup },
                    ...groups.map((g) => ({ value: String(g.id), label: g.name })),
                  ]}
                />
              </div>
              {!groupId && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.clients.groupName}
                  </label>
                  <Input
                    value={createGroupName}
                    onChange={(e) => setCreateGroupName(e.target.value)}
                    placeholder={t.migration.newGroupPlaceholder}
                  />
                </div>
              )}
            </div>

            {preview.sample_clients.length > 0 && (
              <div className="space-y-2 border-t border-hairline pt-4">
                <div className="text-xs font-semibold text-ink">{t.migration.sampleClientsTitle}</div>
                <div className="max-h-56 overflow-auto rounded-md border border-hairline">
                  <table className="w-full text-start text-xs">
                    <thead className="border-b border-hairline bg-subtle text-[11px] text-inkMuted">
                      <tr>
                        <th className="px-3 py-2 text-start">{t.clients.emailOrName}</th>
                        <th className="px-3 py-2 text-start">{t.clients.traffic}</th>
                        <th className="px-3 py-2 text-start">{t.clients.expiry}</th>
                        <th className="px-3 py-2 text-start">{t.protocol}</th>
                        <th className="px-3 py-2 text-start">{t.status}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-hairline">
                      {preview.sample_clients.map((c, idx) => (
                        <tr key={`${c.username}-${idx}`} className="hover:bg-subtle/60">
                          <td className="px-3 py-2 font-medium text-ink">{c.username}</td>
                          <td dir="ltr" className="px-3 py-2 font-mono text-[11px] text-inkSecondary">
                            {formatBytes(c.traffic_used_bytes)} /{' '}
                            {c.traffic_limit_bytes > 0 ? formatBytes(c.traffic_limit_bytes) : t.unlimited}
                          </td>
                          <td dir="ltr" className="px-3 py-2 font-mono text-[11px] text-inkSecondary">
                            {c.expiry_time ? c.expiry_time.slice(0, 10) : t.unlimited}
                          </td>
                          <td className="px-3 py-2">
                            <div className="flex flex-wrap gap-1">
                              {c.inbounds.map((ci, j) => (
                                <Badge key={j} tone="neutral">
                                  {ci.protocol.toUpperCase()}
                                </Badge>
                              ))}
                            </div>
                          </td>
                          <td className="px-3 py-2">
                            <Badge tone={c.enabled ? 'emerald' : 'rose'}>
                              {c.enabled ? t.active : t.disabled}
                            </Badge>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            <div className="flex flex-wrap justify-between gap-2 pt-2">
              <Button type="button" variant="secondary" onClick={() => setStep(1)}>
                {t.migration.backBtn}
              </Button>
              <Button type="button" disabled={busy} onClick={handleExecute}>
                {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <CheckCircle2 className="h-4 w-4" />}
                {busy ? t.migration.executing : t.migration.executeBtn}
              </Button>
            </div>
          </Card>
        </div>
      )}

      {step === 3 && report && (
        <Card className="p-5 space-y-4">
          <div className="flex items-center gap-2.5 text-emerald-600 dark:text-emerald-400">
            <CheckCircle2 className="h-5 w-5" />
            <h2 className="text-base font-semibold">{t.migration.reportTitle}</h2>
          </div>

          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            <div className="rounded-md border border-hairline bg-subtle p-3">
              <div className="text-[11px] text-inkMuted">{t.migration.inboundsCreated}</div>
              <div dir="ltr" className="mt-1 font-mono text-xl font-semibold text-ink">
                {report.inbounds_created}
              </div>
            </div>
            <div className="rounded-md border border-hairline bg-subtle p-3">
              <div className="text-[11px] text-inkMuted">{t.migration.inboundsSkipped}</div>
              <div dir="ltr" className="mt-1 font-mono text-xl font-semibold text-inkSecondary">
                {report.inbounds_skipped}
              </div>
            </div>
            <div className="rounded-md border border-hairline bg-subtle p-3">
              <div className="text-[11px] text-inkMuted">{t.migration.clientsImported}</div>
              <div dir="ltr" className="mt-1 font-mono text-xl font-semibold text-emerald-600 dark:text-emerald-400">
                {report.clients_imported}
              </div>
            </div>
            <div className="rounded-md border border-hairline bg-subtle p-3">
              <div className="text-[11px] text-inkMuted">{t.migration.clientsMerged}</div>
              <div dir="ltr" className="mt-1 font-mono text-xl font-semibold text-sky-600 dark:text-sky-400">
                {report.clients_merged}
              </div>
            </div>
            <div className="rounded-md border border-hairline bg-subtle p-3">
              <div className="text-[11px] text-inkMuted">{t.migration.clientsOverwritten}</div>
              <div dir="ltr" className="mt-1 font-mono text-xl font-semibold text-amber-600 dark:text-amber-400">
                {report.clients_overwritten}
              </div>
            </div>
            <div className="rounded-md border border-hairline bg-subtle p-3">
              <div className="text-[11px] text-inkMuted">{t.migration.clientsSkipped}</div>
              <div dir="ltr" className="mt-1 font-mono text-xl font-semibold text-inkSecondary">
                {report.clients_skipped}
              </div>
            </div>
          </div>

          {report.errors.length > 0 && (
            <div className="rounded-md border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-600 dark:text-rose-400 space-y-1">
              <div className="font-semibold">{t.migration.errorsTitle} ({report.errors.length})</div>
              {report.errors.map((e, i) => (
                <div key={i} dir="ltr" className="font-mono text-[11px]">
                  {e}
                </div>
              ))}
            </div>
          )}

          <div className="flex justify-end">
            <Button onClick={resetWizard}>{t.migration.startNewBtn}</Button>
          </div>
        </Card>
      )}
    </div>
  );
}
