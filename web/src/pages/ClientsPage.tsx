import React, { useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import QRCode from 'qrcode';
import {
  AlertTriangle,
  CalendarPlus,
  Check,
  CheckSquare,
  Clock,
  Copy,
  Download,
  ExternalLink,
  FolderPlus,
  HardDrive,
  Info,
  Layers,
  LayoutGrid,
  Link2,
  Pencil,
  Plus,
  Power,
  QrCode,
  RotateCcw,
  Search,
  Smartphone,
  Square,
  StickyNote,
  Table2,
  Tag,
  Trash2,
  X,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { copyToClipboard } from '../lib/clipboard';
import { useI18n } from '../i18n/I18nContext';
import { bytesToGB, cn, formatBytes, gbToBytes } from '../lib/utils';
import type { Admin, ClientExportResponse, ClientGroup, ClientItem, Inbound } from '../types';
import { Badge, Button, Card, Input, Modal, UnitInput } from '../components/ui/Primitives';
import { Select } from '../components/ui/Select';
import { Checkbox, Switch } from '../components/ui/Controls';
import { DateDurationPicker } from '../components/ui/DateDurationPicker';
import { ClientInfoDrawer } from '../components/ClientInfoDrawer';

interface ClientsPageProps {
  currentAdmin: Admin;
}

const GROUP_COLORS = ['#10b981', '#0ea5e9', '#f59e0b', '#ec4899', '#8b5cf6', '#ef4444', '#14b8a6', '#71717a'];

type BulkModalKind = '' | 'attach_inbounds' | 'detach_inbounds' | 'adjust_expiry' | 'adjust_traffic' | 'set_group';
type ClientQuickFilter = '' | 'expiring' | 'low_traffic' | 'online';
type ClientSort = 'name' | 'expiry' | 'traffic';
interface SavedClientView {
  id: string;
  name: string;
  nodeFilter: string;
  inboundFilter: string;
  statusFilter: string;
  groupFilter: string;
  quickFilter: ClientQuickFilter;
}

function loadSavedClientViews(): SavedClientView[] {
  try {
    const raw = window.localStorage.getItem('mixgate_client_views');
    const parsed: unknown = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed)
      ? parsed.filter(
          (item): item is SavedClientView =>
            item &&
            typeof item.id === 'string' &&
            typeof item.name === 'string' &&
            typeof item.nodeFilter === 'string' &&
            typeof item.inboundFilter === 'string' &&
            typeof item.statusFilter === 'string' &&
            typeof item.groupFilter === 'string' &&
            ['', 'expiring', 'low_traffic', 'online'].includes(item.quickFilter),
        )
      : [];
  } catch {
    return [];
  }
}

function InboundMultiPicker({
  inbounds,
  selectedIds,
  onChange,
  selectAllLabel,
  clearAllLabel,
  selectedLabel,
}: {
  inbounds: Inbound[];
  selectedIds: number[];
  onChange: (next: number[]) => void;
  selectAllLabel: string;
  clearAllLabel: string;
  selectedLabel: string;
}) {
  const grouped = useMemo(() => {
    const map = new Map<string, Inbound[]>();
    for (const inb of inbounds) {
      const key = inb.node_name || `Node #${inb.node_id}`;
      const list = map.get(key) ?? [];
      list.push(inb);
      map.set(key, list);
    }
    return Array.from(map.entries());
  }, [inbounds]);

  const toggle = (id: number) => {
    if (selectedIds.includes(id)) {
      onChange(selectedIds.filter((x) => x !== id));
    } else {
      onChange([...selectedIds, id]);
    }
  };

  return (
    <div className="space-y-2 rounded-lg border border-hairline bg-subtle p-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline pb-2">
        <span className="text-[11px] font-medium text-inkMuted">
          {selectedIds.length} / {inbounds.length} {selectedLabel}
        </span>
        <div className="flex items-center gap-1.5">
          <Button
            type="button"
            size="sm"
            variant="secondary"
            onClick={() => onChange(inbounds.map((i) => i.id))}
          >
            {selectAllLabel}
          </Button>
          <Button type="button" size="sm" variant="ghost" onClick={() => onChange([])}>
            {clearAllLabel}
          </Button>
        </div>
      </div>
      <div className="max-h-52 space-y-2.5 overflow-y-auto pe-1">
        {grouped.map(([nodeName, list]) => (
          <div key={nodeName} className="space-y-1">
            <div className="text-[10px] font-semibold uppercase tracking-wide text-inkMuted">
              {nodeName}
            </div>
            <div className="grid gap-1.5 sm:grid-cols-2">
              {list.map((inb) => {
                const checked = selectedIds.includes(inb.id);
                return (
                  <button
                    key={inb.id}
                    type="button"
                    onClick={() => toggle(inb.id)}
                    className={cn(
                      'flex items-center justify-between gap-2 rounded-md border px-2.5 py-1.5 text-start text-xs transition-colors',
                      checked
                        ? 'border-emerald-500/45 bg-emerald-500/10 text-ink'
                        : 'border-hairline bg-surface text-inkSecondary hover:border-hairlineHover',
                    )}
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      {checked ? (
                        <CheckSquare className="h-3.5 w-3.5 shrink-0 text-emerald-500" />
                      ) : (
                        <Square className="h-3.5 w-3.5 shrink-0 text-inkMuted" />
                      )}
                      <span className="truncate font-medium">{inb.tag}</span>
                    </span>
                    <span className="flex shrink-0 items-center gap-1">
                      <Badge tone={checked ? 'emerald' : 'neutral'}>{inb.protocol.toUpperCase()}</Badge>
                      <span dir="ltr" className="font-mono text-[10px] text-inkMuted">
                        :{inb.listen_port}
                      </span>
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        ))}
        {inbounds.length === 0 && (
          <div className="py-3 text-center text-xs text-inkMuted">--</div>
        )}
      </div>
    </div>
  );
}

export function ClientsPage({ currentAdmin }: ClientsPageProps) {
  const { lang, t } = useI18n();
  const isFa = lang === 'fa';
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();

  const [viewMode, setViewMode] = useState<'table' | 'cards'>('table');
  const [infoClientId, setInfoClientId] = useState<number | null>(null);

  const [search, setSearch] = useState('');
  const [nodeFilter, setNodeFilter] = useState('');
  const [inboundFilter, setInboundFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [groupFilter, setGroupFilter] = useState<string>('');
  const [quickFilter, setQuickFilter] = useState<ClientQuickFilter>('');
  const [clientSort, setClientSort] = useState<ClientSort>('name');
  const [savedViews, setSavedViews] = useState<SavedClientView[]>(loadSavedClientViews);
  const [savedViewName, setSavedViewName] = useState('');
  const [activeSavedView, setActiveSavedView] = useState('');

  const [selectedIds, setSelectedIds] = useState<number[]>([]);
  const [bulkModal, setBulkModal] = useState<BulkModalKind>('');
  const [bulkInboundIds, setBulkInboundIds] = useState<number[]>([]);
  const [bulkDays, setBulkDays] = useState('30');
  const [bulkTrafficGB, setBulkTrafficGB] = useState('10');
  const [bulkTargetGroup, setBulkTargetGroup] = useState('');
  const [bulkFeedback, setBulkFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const [groupModalOpen, setGroupModalOpen] = useState(false);
  const [editingGroup, setEditingGroup] = useState<ClientGroup | null>(null);
  const [grpName, setGrpName] = useState('');
  const [grpColor, setGrpColor] = useState(GROUP_COLORS[0]);
  const [grpDesc, setGrpDesc] = useState('');
  const [grpDefaultInbounds, setGrpDefaultInbounds] = useState<number[]>([]);
  const [grpError, setGrpError] = useState('');

  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<ClientItem | null>(null);
  const [formError, setFormError] = useState('');

  const [selectedInboundIds, setSelectedInboundIds] = useState<number[]>([]);
  const [groupId, setGroupId] = useState('');
  const [note, setNote] = useState('');
  const [emailOrName, setEmailOrName] = useState('');
  const [trafficLimitGB, setTrafficLimitGB] = useState('0');
  const [expiryDate, setExpiryDate] = useState('');
  const [onHold, setOnHold] = useState(false);
  const [onHoldDays, setOnHoldDays] = useState('30');
  const [maxDevices, setMaxDevices] = useState('1');
  const [enabled, setEnabled] = useState(true);

  const [exportModalOpen, setExportModalOpen] = useState(false);
  const [exportData, setExportData] = useState<ClientExportResponse | null>(null);
  const [exportIndex, setExportIndex] = useState(0);
  const [qrUrl, setQrUrl] = useState('');
  const [copiedKey, setCopiedKey] = useState('');

  const nodesQuery = useQuery({ queryKey: ['nodes'], queryFn: api.listNodes });
  const inboundsQuery = useQuery({ queryKey: ['inbounds'], queryFn: () => api.listInbounds() });
  const groupsQuery = useQuery({ queryKey: ['client-groups'], queryFn: api.listClientGroups });
  const settingsQuery = useQuery({ queryKey: ['settings'], queryFn: api.getSettings });
  const clientsQuery = useQuery({
    queryKey: ['clients', nodeFilter, inboundFilter, groupFilter, statusFilter, search],
    queryFn: () =>
      api.listClients({
        node_id: nodeFilter ? Number(nodeFilter) : undefined,
        inbound_id: inboundFilter ? Number(inboundFilter) : undefined,
        group_id: groupFilter ? Number(groupFilter) : undefined,
        status: statusFilter || undefined,
        q: search.trim() || undefined,
      }),
    refetchInterval: 15000,
  });

  const canCreate = currentAdmin.role === 'super_admin' || currentAdmin.permissions.can_create_client;
  const canEdit = currentAdmin.role === 'super_admin' || currentAdmin.permissions.can_edit_client;
  const canDelete = currentAdmin.role === 'super_admin' || currentAdmin.permissions.can_delete_client;

  useEffect(() => {
    const prefillInbound = searchParams.get('createInbound');
    if (prefillInbound && canCreate) {
      setEditing(null);
      setFormError('');
      setSelectedInboundIds([Number(prefillInbound)]);
      setGroupId('');
      setNote('');
      setEmailOrName('');
      setTrafficLimitGB('0');
      setExpiryDate('');
      setOnHold(false);
      setOnHoldDays('30');
      setMaxDevices('1');
      setEnabled(true);
      setModalOpen(true);
      setSearchParams({}, { replace: true });
    }
  }, [searchParams, setSearchParams, canCreate]);

  useEffect(() => {
    if (!exportData || !exportData.configs[exportIndex]) {
      setQrUrl('');
      return;
    }
    const payload = exportData.configs[exportIndex].content;
    if (!payload) {
      setQrUrl('');
      return;
    }
    QRCode.toDataURL(payload, { width: 220, margin: 1 })
      .then(setQrUrl)
      .catch(() => setQrUrl(''));
  }, [exportData, exportIndex]);

  const createMutation = useMutation({
    mutationFn: api.createClient,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['clients'] });
      queryClient.invalidateQueries({ queryKey: ['inbounds'] });
      queryClient.invalidateQueries({ queryKey: ['client-groups'] });
      setModalOpen(false);
    },
    onError: (err) => setFormError(err instanceof ApiError ? err.message : 'Failed to create client'),
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, payload }: { id: number; payload: Parameters<typeof api.updateClient>[1] }) =>
      api.updateClient(id, payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['clients'] });
      queryClient.invalidateQueries({ queryKey: ['inbounds'] });
      queryClient.invalidateQueries({ queryKey: ['client-groups'] });
      setModalOpen(false);
    },
    onError: (err) => setFormError(err instanceof ApiError ? err.message : 'Failed to update client'),
  });

  const toggleMutation = useMutation({
    mutationFn: api.toggleClient,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['clients'] }),
  });

  const resetMutation = useMutation({
    mutationFn: api.resetClientTraffic,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['clients'] }),
  });

  const deleteMutation = useMutation({
    mutationFn: api.deleteClient,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['clients'] });
      queryClient.invalidateQueries({ queryKey: ['client-groups'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    },
  });

  const bulkMutation = useMutation({
    mutationFn: api.bulkClientAction,
    onSuccess: (res) => {
      setBulkModal('');
      setSelectedIds([]);
      setBulkFeedback({
        type: 'ok',
        text: `${t.clients.bulkSuccess}: ${res.affected} (${res.skipped} skipped)`,
      });
      queryClient.invalidateQueries({ queryKey: ['clients'] });
      queryClient.invalidateQueries({ queryKey: ['inbounds'] });
      queryClient.invalidateQueries({ queryKey: ['client-groups'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    },
    onError: (err) =>
      setBulkFeedback({
        type: 'err',
        text: err instanceof ApiError ? err.message : 'Bulk action failed',
      }),
  });

  const saveGroupMutation = useMutation({
    mutationFn: async () => {
      const payload = {
        name: grpName.trim(),
        color: grpColor,
        description: grpDesc.trim(),
        default_inbound_ids: grpDefaultInbounds,
      };
      if (editingGroup) {
        return api.updateClientGroup(editingGroup.id, payload);
      }
      return api.createClientGroup(payload);
    },
    onSuccess: () => {
      setEditingGroup(null);
      setGrpName('');
      setGrpDesc('');
      setGrpColor(GROUP_COLORS[0]);
      setGrpDefaultInbounds([]);
      setGrpError('');
      queryClient.invalidateQueries({ queryKey: ['client-groups'] });
      queryClient.invalidateQueries({ queryKey: ['clients'] });
    },
    onError: (err) => setGrpError(err instanceof ApiError ? err.message : 'Failed to save group'),
  });

  const deleteGroupMutation = useMutation({
    mutationFn: api.deleteClientGroup,
    onSuccess: () => {
      if (groupFilter && !groups.some((g) => String(g.id) === groupFilter)) {
        setGroupFilter('');
      }
      queryClient.invalidateQueries({ queryKey: ['client-groups'] });
      queryClient.invalidateQueries({ queryKey: ['clients'] });
    },
  });

  const nodes = nodesQuery.data?.nodes ?? [];
  const inbounds = inboundsQuery.data?.inbounds ?? [];
  const groups = groupsQuery.data?.groups ?? [];
  const clients = clientsQuery.data?.clients ?? [];
  const quickFilterCounts = useMemo(() => {
    const now = Date.now();
    return {
      expiring: clients.filter((client) => {
        if (!client.enabled || client.on_hold || !client.expiry_time) return false;
        const remaining = new Date(client.expiry_time).getTime() - now;
        return remaining >= 0 && remaining <= 7 * 24 * 60 * 60 * 1000;
      }).length,
      low_traffic: clients.filter(
        (client) =>
          client.enabled &&
          client.traffic_limit_bytes > 0 &&
          client.traffic_used_bytes < client.traffic_limit_bytes &&
          client.traffic_used_bytes / client.traffic_limit_bytes >= 0.9,
      ).length,
      online: clients.filter((client) => client.online).length,
    };
  }, [clients]);
  const visibleClients = useMemo(() => {
    const now = Date.now();
    const filtered = clients.filter((client) => {
      if (quickFilter === 'online') return client.online;
      if (quickFilter === 'expiring') {
        if (!client.enabled || client.on_hold || !client.expiry_time) return false;
        const remaining = new Date(client.expiry_time).getTime() - now;
        return remaining >= 0 && remaining <= 7 * 24 * 60 * 60 * 1000;
      }
      if (quickFilter === 'low_traffic') {
        return (
          client.enabled &&
          client.traffic_limit_bytes > 0 &&
          client.traffic_used_bytes < client.traffic_limit_bytes &&
          client.traffic_used_bytes / client.traffic_limit_bytes >= 0.9
        );
      }
      return true;
    });
    return filtered.sort((a, b) => {
      if (clientSort === 'traffic') return b.traffic_used_bytes - a.traffic_used_bytes;
      if (clientSort === 'expiry') {
        const aExpiry = a.expiry_time ? new Date(a.expiry_time).getTime() : Number.POSITIVE_INFINITY;
        const bExpiry = b.expiry_time ? new Date(b.expiry_time).getTime() : Number.POSITIVE_INFINITY;
        return aExpiry - bExpiry;
      }
      return a.email_or_name.localeCompare(b.email_or_name, lang);
    });
  }, [clients, clientSort, lang, quickFilter]);

  useEffect(() => {
    try {
      window.localStorage.setItem('mixgate_client_views', JSON.stringify(savedViews));
    } catch {
    }
  }, [savedViews]);

  const saveCurrentView = () => {
    const name = savedViewName.trim();
    if (!name) return;
    const view: SavedClientView = {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      name,
      nodeFilter,
      inboundFilter,
      statusFilter,
      groupFilter,
      quickFilter,
    };
    setSavedViews((current) => [...current.filter((item) => item.name !== name), view]);
    setActiveSavedView(view.id);
    setSavedViewName('');
  };

  const applySavedView = (id: string) => {
    setActiveSavedView(id);
    const view = savedViews.find((item) => item.id === id);
    if (!view) return;
    setNodeFilter(view.nodeFilter);
    setInboundFilter(view.inboundFilter);
    setStatusFilter(view.statusFilter);
    setGroupFilter(view.groupFilter);
    setQuickFilter(view.quickFilter);
    setSearch('');
  };

  const exportClientsCSV = () => {
    const csvCell = (value: string | number) => {
      const text = String(value);
      const safeText = typeof value === 'string' && /^[\u0000-\u0020]*[=+\-@]/.test(text)
        ? `'${text}`
        : text;
      return `"${safeText.replace(/"/g, '""')}"`;
    };
    const header = [
      t.clients.emailOrName,
      t.clients.groupName,
      t.clients.attachedInboundsLabel,
      t.clients.csvTrafficUsed,
      t.clients.trafficLimitGB,
      t.clients.expiry,
      t.online,
      t.enabled,
    ];
    const rows = visibleClients.map((client) => [
      client.email_or_name,
      client.group_name || '',
      (client.attached_inbounds ?? []).map((inbound) => inbound.inbound_tag).join('; '),
      bytesToGB(client.traffic_used_bytes),
      client.traffic_limit_bytes > 0 ? bytesToGB(client.traffic_limit_bytes) : t.unlimited,
      client.expiry_time || '',
      client.online ? t.online : t.offline,
      client.enabled ? t.enabled : t.disabled,
    ]);
    const csv = `\uFEFF${[header, ...rows].map((row) => row.map(csvCell).join(',')).join('\r\n')}`;
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `mixgate-clients-${new Date().toISOString().slice(0, 10)}.csv`;
    anchor.click();
    URL.revokeObjectURL(url);
  };

  const openCreate = () => {
    setEditing(null);
    setFormError('');
    const firstInb = inbounds[0];
    setSelectedInboundIds(firstInb ? [firstInb.id] : []);
    setGroupId(groupFilter || '');
    if (groupFilter) {
      const g = groups.find((x) => String(x.id) === groupFilter);
      if (g && g.default_inbound_ids.length > 0) {
        setSelectedInboundIds(g.default_inbound_ids);
      }
    }
    setNote('');
    setEmailOrName('');
    setTrafficLimitGB('0');
    setExpiryDate('');
    setOnHold(false);
    setOnHoldDays('30');
    setMaxDevices('1');
    setEnabled(true);
    setModalOpen(true);
  };

  const openEdit = (cl: ClientItem) => {
    setEditing(cl);
    setFormError('');
    const attachedIds =
      cl.inbound_ids && cl.inbound_ids.length > 0 ? cl.inbound_ids : [cl.inbound_id];
    setSelectedInboundIds(attachedIds);
    setGroupId(cl.group_id ? String(cl.group_id) : '');
    setNote(cl.note || '');
    setEmailOrName(cl.email_or_name);
    setTrafficLimitGB(String(bytesToGB(cl.traffic_limit_bytes)));
    setExpiryDate(cl.expiry_time ? cl.expiry_time.slice(0, 10) : '');
    setOnHold(cl.on_hold);
    setOnHoldDays(String(Math.max(1, Math.round(cl.on_hold_duration_sec / 86400))));
    setMaxDevices(String(cl.max_devices || 1));
    setEnabled(cl.enabled);
    setModalOpen(true);
  };

  const openExport = async (cl: ClientItem) => {
    try {
      const res = await api.exportClient(cl.id);
      setExportData(res);
      setExportIndex(0);
      setExportModalOpen(true);
    } catch {
    }
  };

  const handleCopy = async (key: string, val: string) => {
    const ok = await copyToClipboard(val);
    if (ok) {
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(''), 2000);
    }
  };

  const handleDownload = (filename: string, content: string) => {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError('');
    if (selectedInboundIds.length === 0) {
      setFormError('Select at least one inbound');
      return;
    }
    const trafficBytes = gbToBytes(Number(trafficLimitGB) || 0);
    const holdSec = onHold ? Math.max(1, Number(onHoldDays) || 30) * 86400 : 0;
    const expiryIso = !onHold && expiryDate ? `${expiryDate}T23:59:59Z` : '';
    const devLimit = Math.min(10, Math.max(1, Number(maxDevices) || 1));
    const parsedGroupId = groupId ? Number(groupId) : 0;

    if (editing) {
      updateMutation.mutate({
        id: editing.id,
        payload: {
          inbound_ids: selectedInboundIds,
          group_id: parsedGroupId,
          note: note.trim(),
          email_or_name: emailOrName.trim(),
          traffic_limit_bytes: trafficBytes,
          expiry_time: expiryIso,
          on_hold: onHold,
          on_hold_duration_sec: holdSec,
          max_devices: devLimit,
          enabled,
        },
      });
    } else {
      createMutation.mutate({
        inbound_ids: selectedInboundIds,
        group_id: parsedGroupId > 0 ? parsedGroupId : null,
        note: note.trim(),
        email_or_name: emailOrName.trim(),
        traffic_limit_bytes: trafficBytes,
        expiry_time: expiryIso || undefined,
        on_hold: onHold,
        on_hold_duration_sec: holdSec,
        max_devices: devLimit,
        enabled,
      });
    }
  };

  const toggleSelectClient = (id: number) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const allVisibleSelected = visibleClients.length > 0 && visibleClients.every((c) => selectedIds.includes(c.id));
  const toggleSelectAllVisible = () => {
    if (allVisibleSelected) {
      setSelectedIds((ids) => ids.filter((id) => !visibleClients.some((client) => client.id === id)));
    } else {
      setSelectedIds((ids) => Array.from(new Set([...ids, ...visibleClients.map((c) => c.id)])));
    }
  };

  const activeConfig = exportData?.configs?.[exportIndex];
  const infoClient = useMemo(
    () => (infoClientId !== null ? clients.find((c) => c.id === infoClientId) ?? null : null),
    [clients, infoClientId],
  );
  const subBaseUrl =
    settingsQuery.data?.settings.effective_sub_url ||
    (typeof window !== 'undefined' ? `${window.location.protocol}//${window.location.hostname}:2096` : '');
  const buildClientSubUrl = (token: string) => `${subBaseUrl}/sub/${token}`;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <h1 className="text-xl font-semibold tracking-tight text-ink">{t.clients.title}</h1>
          <Badge tone="neutral" className="font-mono">
            {visibleClients.length}
          </Badge>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="secondary" onClick={exportClientsCSV} disabled={visibleClients.length === 0}>
            <Download className="h-3.5 w-3.5" />
            {t.clients.exportCsv}
          </Button>
          <div className="inline-flex rounded-md border border-hairline bg-subtle p-0.5">
            <button
              type="button"
              onClick={() => setViewMode('table')}
              title={isFa ? 'نمای جدول' : 'Table View'}
              className={cn(
                'rounded px-2 py-1 text-xs transition-colors',
                viewMode === 'table' ? 'bg-surface text-ink shadow-sm' : 'text-inkMuted hover:text-ink',
              )}
            >
              <Table2 className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={() => setViewMode('cards')}
              title={isFa ? 'نمای کارت' : 'Card View'}
              className={cn(
                'rounded px-2 py-1 text-xs transition-colors',
                viewMode === 'cards' ? 'bg-surface text-ink shadow-sm' : 'text-inkMuted hover:text-ink',
              )}
            >
              <LayoutGrid className="h-3.5 w-3.5" />
            </button>
          </div>
          {(canCreate || canEdit) && (
            <Button
              size="sm"
              variant="secondary"
              onClick={() => {
                setEditingGroup(null);
                setGrpName('');
                setGrpDesc('');
                setGrpColor(GROUP_COLORS[0]);
                setGrpDefaultInbounds([]);
                setGrpError('');
                setGroupModalOpen(true);
              }}
            >
              <FolderPlus className="h-3.5 w-3.5 text-emerald-500" />
              {t.clients.manageGroups}
            </Button>
          )}
          {canCreate && (
            <Button size="sm" onClick={openCreate}>
              <Plus className="h-3.5 w-3.5" />
              {t.clients.addClient}
            </Button>
          )}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        <button
          type="button"
          onClick={() => setGroupFilter('')}
          className={cn(
            'inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium transition-colors',
            groupFilter === ''
              ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
              : 'border-hairline bg-surface text-inkSecondary hover:border-hairlineHover hover:text-ink',
          )}
        >
          <Tag className="h-3 w-3" />
          <span>{t.clients.allGroups}</span>
        </button>
        {groups.map((g) => (
          <button
            key={g.id}
            type="button"
            onClick={() => setGroupFilter(String(g.id))}
            className={cn(
              'inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium transition-colors',
              groupFilter === String(g.id)
                ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                : 'border-hairline bg-surface text-inkSecondary hover:border-hairlineHover hover:text-ink',
            )}
          >
            <span className="h-2 w-2 rounded-full" style={{ backgroundColor: g.color || '#10b981' }} />
            <span>{g.name}</span>
            <span className="rounded-full bg-subtle px-1.5 py-0.2 font-mono text-[10px] text-inkMuted">
              {g.client_count}
            </span>
          </button>
        ))}
      </div>

      <Card className="p-3.5">
        <div className="grid gap-2.5 md:grid-cols-12">
          <div className="relative md:col-span-5">
            <Search className="pointer-events-none absolute start-2.5 top-2 h-4 w-4 text-inkMuted" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t.clients.searchPlaceholder}
              className="ps-8"
            />
          </div>
          <div className="md:col-span-2">
            <Select
              value={nodeFilter}
              onChange={setNodeFilter}
              options={[
                { value: '', label: t.inbounds.allNodes },
                ...nodes.map((n) => ({ value: String(n.id), label: n.name })),
              ]}
            />
          </div>
          <div className="md:col-span-2">
            <Select
              value={inboundFilter}
              onChange={setInboundFilter}
              options={[
                { value: '', label: t.clients.allInbounds },
                ...inbounds.map((i) => ({ value: String(i.id), label: `${i.tag} (${i.protocol.toUpperCase()})` })),
              ]}
            />
          </div>
          <div className="md:col-span-2">
            <Select
              value={statusFilter}
              onChange={setStatusFilter}
              options={[
                { value: '', label: t.clients.allStatuses },
                { value: 'active', label: t.active },
                { value: 'disabled', label: t.disabled },
                { value: 'online', label: t.online },
                { value: 'on_hold', label: t.clients.onHold },
              ]}
            />
          </div>
          <div className="flex items-center justify-end md:col-span-1">
            {(canEdit || canDelete) && visibleClients.length > 0 && (
              <Button
                type="button"
                size="sm"
                variant={allVisibleSelected ? 'primary' : 'secondary'}
                onClick={toggleSelectAllVisible}
                title={t.clients.selectAll}
                className="w-full"
              >
                {allVisibleSelected ? <CheckSquare className="h-3.5 w-3.5" /> : <Square className="h-3.5 w-3.5" />}
                {t.all}
              </Button>
            )}
          </div>
        </div>
      </Card>

      <Card className="space-y-3 p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            {([
              ['', t.clients.allClients, clients.length],
              ['expiring', t.clients.expiringSoon, quickFilterCounts.expiring],
              ['low_traffic', t.clients.lowTraffic, quickFilterCounts.low_traffic],
              ['online', t.clients.onlineNow, quickFilterCounts.online],
            ] as const).map(([value, label, count]) => (
              <button
                key={value}
                type="button"
                onClick={() => setQuickFilter(value)}
                className={cn(
                  'inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium transition-colors',
                  quickFilter === value
                    ? 'border-sky-500/40 bg-sky-500/12 text-sky-700 dark:text-sky-300'
                    : 'border-hairline bg-surface text-inkSecondary hover:border-hairlineHover hover:text-ink',
                )}
              >
                {label}
                <span className="font-mono text-[10px] opacity-70">{count}</span>
              </button>
            ))}
          </div>
          <div className="w-full sm:w-48">
            <Select
              value={clientSort}
              onChange={(value) => setClientSort(value as ClientSort)}
              options={[
                { value: 'name', label: t.clients.sortName },
                { value: 'expiry', label: t.clients.sortExpiry },
                { value: 'traffic', label: t.clients.sortTraffic },
              ]}
            />
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2 border-t border-hairline pt-3">
          <div className="min-w-[180px] flex-1 sm:max-w-xs">
            <Select
              value={activeSavedView}
              onChange={applySavedView}
              options={[
                { value: '', label: t.clients.savedViews },
                ...savedViews.map((view) => ({ value: view.id, label: view.name })),
              ]}
            />
          </div>
          <Input
            value={savedViewName}
            onChange={(event) => setSavedViewName(event.target.value)}
            placeholder={t.clients.viewName}
            className="w-full sm:max-w-48"
            maxLength={40}
          />
          <Button size="sm" variant="secondary" onClick={saveCurrentView} disabled={!savedViewName.trim()}>
            {t.clients.saveView}
          </Button>
          {activeSavedView && (
            <Button
              size="sm"
              variant="ghost"
              title={t.clients.deleteView}
              onClick={() => {
                setSavedViews((current) => current.filter((view) => view.id !== activeSavedView));
                setActiveSavedView('');
              }}
            >
              <Trash2 className="h-3.5 w-3.5 text-rose-500" />
            </Button>
          )}
        </div>
      </Card>

      {bulkFeedback && (
        <div
          className={
            bulkFeedback.type === 'ok'
              ? 'flex items-center justify-between rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2 text-xs text-emerald-700 dark:text-emerald-400'
              : 'flex items-center justify-between rounded-md border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-xs text-rose-600 dark:text-rose-400'
          }
        >
          <span>{bulkFeedback.text}</span>
          <button type="button" onClick={() => setBulkFeedback(null)} className="p-0.5 hover:opacity-75">
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {selectedIds.length > 0 && (canEdit || canDelete) && (
        <Card className="sticky top-14 z-20 flex flex-wrap items-center justify-between gap-2 border-emerald-500/40 bg-panel/95 p-3 shadow-lg backdrop-blur-sm">
          <div className="flex items-center gap-2">
            <Badge tone="emerald">
              {selectedIds.length} {t.clients.selectedCount}
            </Badge>
            <Button size="sm" variant="ghost" onClick={() => setSelectedIds([])}>
              {t.clients.clearAll}
            </Button>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {canEdit && (
              <>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => {
                    setBulkInboundIds([]);
                    setBulkModal('attach_inbounds');
                  }}
                >
                  <Layers className="h-3.5 w-3.5 text-emerald-500" />
                  {t.clients.bulkAttachInbounds}
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => {
                    setBulkInboundIds([]);
                    setBulkModal('detach_inbounds');
                  }}
                >
                  {t.clients.bulkDetachInbounds}
                </Button>
                <Button size="sm" variant="secondary" onClick={() => setBulkModal('adjust_expiry')}>
                  <CalendarPlus className="h-3.5 w-3.5 text-sky-500" />
                  {t.clients.bulkAdjustDays}
                </Button>
                <Button size="sm" variant="secondary" onClick={() => setBulkModal('adjust_traffic')}>
                  <HardDrive className="h-3.5 w-3.5 text-amber-500" />
                  {t.clients.bulkAdjustTraffic}
                </Button>
                <Button size="sm" variant="secondary" onClick={() => setBulkModal('set_group')}>
                  <Tag className="h-3.5 w-3.5" />
                  {t.clients.bulkMoveGroup}
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={bulkMutation.isPending}
                  onClick={() => bulkMutation.mutate({ action: 'enable', client_ids: selectedIds })}
                >
                  {t.clients.bulkEnable}
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={bulkMutation.isPending}
                  onClick={() => bulkMutation.mutate({ action: 'disable', client_ids: selectedIds })}
                >
                  {t.clients.bulkDisable}
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={bulkMutation.isPending}
                  onClick={() => bulkMutation.mutate({ action: 'reset_traffic', client_ids: selectedIds })}
                >
                  {t.clients.bulkResetTraffic}
                </Button>
              </>
            )}
            {canDelete && (
              <Button
                size="sm"
                variant="danger"
                disabled={bulkMutation.isPending}
                onClick={() => {
                  if (window.confirm(`${t.confirmDelete} (${selectedIds.length})`)) {
                    bulkMutation.mutate({ action: 'delete', client_ids: selectedIds });
                  }
                }}
              >
                <Trash2 className="h-3.5 w-3.5" />
                {t.clients.bulkDelete}
              </Button>
            )}
          </div>
        </Card>
      )}

      {viewMode === 'table' ? (
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-start text-xs">
              <thead>
                <tr className="border-b border-hairline bg-subtle/60 text-[11px] font-medium uppercase tracking-wider text-inkMuted">
                  {(canEdit || canDelete) && (
                    <th className="w-9 px-3 py-2.5">
                      <Checkbox checked={allVisibleSelected} onChange={() => toggleSelectAllVisible()} />
                    </th>
                  )}
                  <th className="px-3 py-2.5 text-start">{t.clients.emailOrName}</th>
                  <th className="px-3 py-2.5 text-start">{t.status}</th>
                  <th className="px-3 py-2.5 text-start">{t.info.activeInbounds}</th>
                  <th className="min-w-[170px] px-3 py-2.5 text-start">{t.clients.traffic}</th>
                  <th className="px-3 py-2.5 text-start">{t.clients.expiry}</th>
                  <th className="px-3 py-2.5 text-end">{t.actions}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-hairline">
                {visibleClients.map((cl) => {
                  const trafficPct =
                    cl.traffic_limit_bytes > 0
                      ? Math.min(100, Math.round((cl.traffic_used_bytes / cl.traffic_limit_bytes) * 100))
                      : 0;
                  const isWaitingHold = cl.on_hold && !cl.first_connected_at;
                  const isSelected = selectedIds.includes(cl.id);
                  const attached = cl.attached_inbounds ?? [];
                  const expired = cl.expiry_time ? new Date(cl.expiry_time).getTime() < Date.now() : false;
                  const depleted = cl.traffic_limit_bytes > 0 && cl.traffic_used_bytes >= cl.traffic_limit_bytes;

                  return (
                    <tr
                      key={cl.id}
                      className={cn(
                        'transition-colors hover:bg-subtle/40',
                        isSelected && 'bg-emerald-500/5',
                      )}
                    >
                      {(canEdit || canDelete) && (
                        <td className="px-3 py-2.5">
                          <Checkbox checked={isSelected} onChange={() => toggleSelectClient(cl.id)} />
                        </td>
                      )}
                      <td className="px-3 py-2.5">
                        <div className="flex items-center gap-2">
                          <span
                            className={`h-2 w-2 shrink-0 rounded-full ${cl.online ? 'bg-emerald-500' : 'bg-zinc-500/50'}`}
                          />
                          <button
                            type="button"
                            onClick={() => setInfoClientId(cl.id)}
                            className="truncate text-start font-semibold text-ink hover:text-emerald-600 dark:hover:text-emerald-400"
                          >
                            {cl.email_or_name}
                          </button>
                          {cl.group_name && (
                            <span className="inline-flex items-center gap-1 rounded-full border border-hairline bg-subtle px-1.5 py-0.5 text-[10px] font-medium text-inkSecondary">
                              <span
                                className="h-1.5 w-1.5 rounded-full"
                                style={{ backgroundColor: cl.group_color || '#10b981' }}
                              />
                              {cl.group_name}
                            </span>
                          )}
                        </div>
                        {cl.note && (
                          <div className="mt-0.5 max-w-[240px] truncate text-[10px] text-inkMuted">
                            {cl.note}
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="flex flex-wrap items-center gap-1">
                          {!cl.enabled ? (
                            <Badge tone="rose">{t.disabled}</Badge>
                          ) : depleted ? (
                            <Badge tone="rose">{t.clients.depleted}</Badge>
                          ) : expired ? (
                            <Badge tone="rose">{t.clients.expired}</Badge>
                          ) : isWaitingHold ? (
                            <Badge tone="amber">{t.clients.onHold}</Badge>
                          ) : cl.online ? (
                            <Badge tone="emerald">{t.online}</Badge>
                          ) : (
                            <Badge tone="emerald">{t.active}</Badge>
                          )}
                        </div>
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="flex flex-wrap items-center gap-1">
                          {attached.slice(0, 2).map((ai) => (
                            <Badge key={ai.inbound_id} tone="neutral" className="font-mono text-[10px]">
                              {ai.inbound_tag}
                            </Badge>
                          ))}
                          {attached.length > 2 && (
                            <Badge tone="neutral" className="font-mono text-[10px]">
                              +{attached.length - 2}
                            </Badge>
                          )}
                          {attached.length === 0 && (
                            <span className="text-inkMuted">{cl.inbound_tag || '-'}</span>
                          )}
                        </div>
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="space-y-1">
                          <div dir="ltr" className="font-mono text-[11px] text-ink">
                            {formatBytes(cl.traffic_used_bytes)}{' '}
                            <span className="text-inkMuted">
                              / {cl.traffic_limit_bytes === 0 ? t.unlimited : formatBytes(cl.traffic_limit_bytes)}
                            </span>
                          </div>
                          <div className="h-1.5 w-full overflow-hidden rounded-full bg-hairline">
                            <div
                              className={`h-full rounded-full ${trafficPct >= 90 ? 'bg-rose-500' : 'bg-emerald-500'}`}
                              style={{ width: `${cl.traffic_limit_bytes === 0 ? 8 : trafficPct}%` }}
                            />
                          </div>
                        </div>
                      </td>
                      <td className="px-3 py-2.5">
                        <span dir="ltr" className="font-mono text-[11px] text-inkSecondary">
                          {isWaitingHold
                            ? `${Math.round(cl.on_hold_duration_sec / 86400)}d (${t.clients.onHold})`
                            : cl.expiry_time
                              ? cl.expiry_time.slice(0, 10)
                              : t.unlimited}
                        </span>
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="flex items-center justify-end gap-0.5">
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 w-7 p-0 text-sky-500 hover:bg-sky-500/10"
                            title={isFa ? 'جزئیات کاربر' : 'Client Info'}
                            onClick={() => setInfoClientId(cl.id)}
                          >
                            <Info className="h-3.5 w-3.5" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 w-7 p-0"
                            title={t.clients.exportConfig}
                            onClick={() => openExport(cl)}
                          >
                            <QrCode className="h-3.5 w-3.5 text-emerald-500" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 w-7 p-0"
                            title={t.clients.copySubLink}
                            onClick={() => handleCopy(`row-sub-${cl.id}`, buildClientSubUrl(cl.sub_token))}
                          >
                            {copiedKey === `row-sub-${cl.id}` ? (
                              <Check className="h-3.5 w-3.5 text-emerald-500" />
                            ) : (
                              <Link2 className="h-3.5 w-3.5" />
                            )}
                          </Button>
                          {canEdit && (
                            <>
                              <Button
                                size="sm"
                                variant="ghost"
                                className="h-7 w-7 p-0"
                                title={t.clients.toggleEnable}
                                onClick={() => toggleMutation.mutate(cl.id)}
                              >
                                <Power className="h-3.5 w-3.5" />
                              </Button>
                              <Button
                                size="sm"
                                variant="ghost"
                                className="h-7 w-7 p-0"
                                title={t.clients.resetTraffic}
                                onClick={() => resetMutation.mutate(cl.id)}
                              >
                                <RotateCcw className="h-3.5 w-3.5" />
                              </Button>
                              <Button
                                size="sm"
                                variant="ghost"
                                className="h-7 w-7 p-0"
                                title={t.edit}
                                onClick={() => openEdit(cl)}
                              >
                                <Pencil className="h-3.5 w-3.5" />
                              </Button>
                            </>
                          )}
                          {canDelete && (
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-7 w-7 p-0 text-rose-500 hover:bg-rose-500/10 hover:text-rose-600"
                              title={t.delete}
                              onClick={() => {
                                if (window.confirm(`${t.confirmDelete} (${cl.email_or_name})`)) {
                                  deleteMutation.mutate(cl.id);
                                }
                              }}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </Button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
                {visibleClients.length === 0 && (
                  <tr>
                    <td colSpan={7} className="px-4 py-10 text-center text-xs text-inkMuted">
                      {t.clients.noClients}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </Card>
      ) : (
      <div className="grid gap-3.5 md:grid-cols-2 xl:grid-cols-3">
        {visibleClients.map((cl) => {
          const trafficPct =
            cl.traffic_limit_bytes > 0
              ? Math.min(100, Math.round((cl.traffic_used_bytes / cl.traffic_limit_bytes) * 100))
              : 0;
          const isWaitingHold = cl.on_hold && !cl.first_connected_at;
          const isSelected = selectedIds.includes(cl.id);
          const attached = cl.attached_inbounds ?? [];

          return (
            <Card
              key={cl.id}
              className={cn(
                'flex flex-col justify-between p-4 transition-colors',
                isSelected && 'border-emerald-500/50 ring-1 ring-emerald-500/30',
              )}
            >
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex min-w-0 items-start gap-2">
                    {(canEdit || canDelete) && (
                      <div className="mt-0.5 shrink-0">
                        <Checkbox checked={isSelected} onChange={() => toggleSelectClient(cl.id)} />
                      </div>
                    )}
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span
                          className={`h-2 w-2 shrink-0 rounded-full ${cl.online ? 'bg-emerald-500' : 'bg-zinc-500'}`}
                        />
                        <button
                          type="button"
                          onClick={() => setInfoClientId(cl.id)}
                          className="truncate text-start text-sm font-semibold text-ink hover:text-emerald-600 dark:hover:text-emerald-400"
                        >
                          {cl.email_or_name}
                        </button>
                      </div>
                      <div className="mt-0.5 text-xs text-inkMuted">
                        {attached.length > 1
                          ? `${attached.length} ${t.info.activeInbounds}`
                          : `${cl.node_name} · ${cl.inbound_tag} (${cl.inbound_protocol?.toUpperCase()})`}
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 w-7 p-0 text-sky-500 hover:bg-sky-500/10"
                      title={isFa ? 'جزئیات کاربر' : 'Client Info'}
                      onClick={() => setInfoClientId(cl.id)}
                    >
                      <Info className="h-3.5 w-3.5" />
                    </Button>
                    <Badge tone={cl.enabled ? 'emerald' : 'rose'}>
                      {cl.enabled ? t.active : t.disabled}
                    </Badge>
                  </div>
                </div>

                <div className="flex flex-wrap gap-1.5">
                  {cl.group_name && (
                    <span className="inline-flex items-center gap-1 rounded-full border border-hairline bg-subtle px-2 py-0.5 text-[10px] font-semibold text-ink">
                      <span
                        className="h-1.5 w-1.5 rounded-full"
                        style={{ backgroundColor: cl.group_color || '#10b981' }}
                      />
                      {cl.group_name}
                    </span>
                  )}
                  {attached.slice(0, 4).map((ai) => (
                    <Badge key={ai.inbound_id} tone="neutral">
                      {ai.inbound_tag} · {ai.inbound_protocol?.toUpperCase()}
                    </Badge>
                  ))}
                  {attached.length > 4 && <Badge tone="neutral">+{attached.length - 4}</Badge>}
                  <Badge tone="neutral">
                    <Smartphone className="h-3 w-3" /> {cl.max_devices} {t.clients.devicesBadge}
                  </Badge>
                  {isWaitingHold && (
                    <Badge tone="amber">
                      <Clock className="h-3 w-3" /> {t.clients.onHold} ({Math.round(cl.on_hold_duration_sec / 86400)}d)
                    </Badge>
                  )}
                  {cl.flapping_count > 0 && (
                    <Badge tone="rose">
                      <AlertTriangle className="h-3 w-3" /> {t.clients.flappingWarning} ({cl.flapping_count})
                    </Badge>
                  )}
                </div>

                {cl.note && (
                  <div className="flex items-center gap-1.5 truncate rounded border border-hairline bg-subtle/60 px-2 py-1 text-[11px] text-inkSecondary">
                    <StickyNote className="h-3 w-3 shrink-0 text-inkMuted" />
                    <span className="truncate">{cl.note}</span>
                  </div>
                )}

                <div className="space-y-2 rounded-md border border-hairline bg-subtle p-2.5 text-xs">
                  <div>
                    <div className="mb-1 flex items-center justify-between">
                      <span className="text-inkMuted">{t.clients.traffic}</span>
                      <span dir="ltr" className="font-mono text-ink">
                        {formatBytes(cl.traffic_used_bytes)} /{' '}
                        {cl.traffic_limit_bytes === 0 ? t.unlimited : formatBytes(cl.traffic_limit_bytes)}
                      </span>
                    </div>
                    <div className="h-1.5 overflow-hidden rounded-full bg-hairline">
                      <div
                        className={`h-full rounded-full transition-all ${trafficPct >= 90 ? 'bg-rose-500' : 'bg-emerald-500'}`}
                        style={{ width: `${cl.traffic_limit_bytes === 0 ? 10 : trafficPct}%` }}
                      />
                    </div>
                  </div>

                  <div className="flex items-center justify-between pt-0.5">
                    <span className="text-inkMuted">{t.clients.expiry}</span>
                    <span dir="ltr" className="font-mono text-inkSecondary">
                      {isWaitingHold
                        ? t.clients.waitingFirstConn
                        : cl.expiry_time
                          ? cl.expiry_time.slice(0, 10)
                          : t.unlimited}
                    </span>
                  </div>
                </div>
              </div>

              <div className="mt-3.5 space-y-2 border-t border-hairline pt-3">
                <div className="grid grid-cols-3 gap-1.5">
                  <Button
                    size="sm"
                    variant="primary"
                    className="w-full justify-center whitespace-nowrap px-2"
                    onClick={() => openExport(cl)}
                  >
                    <QrCode className="h-3.5 w-3.5 shrink-0" />
                    <span className="truncate">{t.clients.exportConfig}</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    className={cn(
                      'w-full justify-center whitespace-nowrap px-2',
                      copiedKey === `row-sub-${cl.id}` &&
                        'border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400',
                    )}
                    onClick={() => handleCopy(`row-sub-${cl.id}`, buildClientSubUrl(cl.sub_token))}
                  >
                    {copiedKey === `row-sub-${cl.id}` ? (
                      <Check className="h-3.5 w-3.5 shrink-0 text-emerald-500" />
                    ) : (
                      <Link2 className="h-3.5 w-3.5 shrink-0 text-emerald-500" />
                    )}
                    <span className="truncate">
                      {copiedKey === `row-sub-${cl.id}` ? t.copied : t.clients.copySubLink}
                    </span>
                  </Button>
                  <a
                    href={`${buildClientSubUrl(cl.sub_token)}?format=html`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex w-full items-center justify-center gap-1 whitespace-nowrap rounded-md border border-hairline bg-subtle px-2 py-1.5 text-xs font-medium text-ink transition-colors hover:border-hairlineHover hover:bg-hairline"
                  >
                    <ExternalLink className="h-3.5 w-3.5 shrink-0 text-emerald-500" />
                    <span className="truncate">{t.clients.openSubPage}</span>
                  </a>
                </div>

                {(canEdit || canDelete) && (
                  <div className="flex items-center justify-between gap-1.5 rounded-md border border-hairline bg-subtle/60 px-2 py-1">
                    <span className="text-[10px] font-medium uppercase tracking-wide text-inkMuted">
                      {t.actions}
                    </span>
                    <div className="flex items-center gap-1">
                      {canEdit && (
                        <>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 w-7 p-0"
                            title={t.clients.toggleEnable}
                            onClick={() => toggleMutation.mutate(cl.id)}
                          >
                            <Power className="h-3.5 w-3.5" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 w-7 p-0"
                            title={t.clients.resetTraffic}
                            onClick={() => resetMutation.mutate(cl.id)}
                          >
                            <RotateCcw className="h-3.5 w-3.5" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 w-7 p-0"
                            title={t.edit}
                            onClick={() => openEdit(cl)}
                          >
                            <Pencil className="h-3.5 w-3.5" />
                          </Button>
                        </>
                      )}
                      {canDelete && (
                        <Button
                          size="sm"
                          variant="ghost"
                          className="h-7 w-7 p-0 text-rose-500 hover:bg-rose-500/10 hover:text-rose-600"
                          title={t.delete}
                          onClick={() => {
                            if (window.confirm(`${t.confirmDelete} (${cl.email_or_name})`)) {
                              deleteMutation.mutate(cl.id);
                            }
                          }}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      )}
                    </div>
                  </div>
                )}
              </div>
            </Card>
          );
        })}
        {visibleClients.length === 0 && (
          <Card className="col-span-full p-8 text-center text-xs text-inkMuted">
            {t.clients.noClients}
          </Card>
        )}
      </div>
      )}

      <Modal
        open={modalOpen}
        size="lg"
        title={editing ? `${t.clients.editClient}: ${editing.email_or_name}` : t.clients.addClient}
        onClose={() => setModalOpen(false)}
      >
        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="grid gap-3.5 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.emailOrName}
              </label>
              <Input
                required
                value={emailOrName}
                onChange={(e) => setEmailOrName(e.target.value)}
                placeholder="user@example.com"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.selectGroup}
              </label>
              <Select
                value={groupId}
                onChange={(val) => {
                  setGroupId(val);
                  if (!editing && val) {
                    const grp = groups.find((g) => String(g.id) === val);
                    if (grp && grp.default_inbound_ids.length > 0) {
                      setSelectedInboundIds(grp.default_inbound_ids);
                    }
                  }
                }}
                options={[
                  { value: '', label: t.clients.noGroup },
                  ...groups.map((g) => ({ value: String(g.id), label: g.name })),
                ]}
              />
            </div>
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {t.clients.attachedInboundsLabel}
            </label>
            <InboundMultiPicker
              inbounds={inbounds}
              selectedIds={selectedInboundIds}
              onChange={setSelectedInboundIds}
              selectAllLabel={t.clients.selectAll}
              clearAllLabel={t.clients.clearAll}
              selectedLabel={t.clients.inboundsSelected}
            />
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {t.clients.noteLabel}
            </label>
            <Input
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder={t.clients.notePlaceholder}
            />
          </div>

          <div className="grid gap-3.5 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.trafficLimitGB}
              </label>
              <UnitInput
                unit="GB"
                type="number"
                min={0}
                step="0.5"
                value={trafficLimitGB}
                onChange={(e) => setTrafficLimitGB(e.target.value)}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.maxDevices}
              </label>
              <Input
                type="number"
                min={1}
                max={10}
                className="font-mono"
                value={maxDevices}
                onChange={(e) => setMaxDevices(e.target.value)}
              />
            </div>
          </div>

          <Switch checked={onHold} onChange={setOnHold} label={t.clients.onHoldMode} />

          {onHold ? (
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.onHoldDays}
              </label>
              <Input
                type="number"
                min={1}
                className="font-mono"
                value={onHoldDays}
                onChange={(e) => setOnHoldDays(e.target.value)}
              />
            </div>
          ) : (
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.expiryDate}
              </label>
              <DateDurationPicker value={expiryDate} onChange={setExpiryDate} />
            </div>
          )}

          <Switch checked={enabled} onChange={setEnabled} label={t.enabled} />

          {formError && (
            <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-400">
              {formError}
            </div>
          )}

          <div className="flex justify-end gap-2">
            <Button type="button" variant="secondary" onClick={() => setModalOpen(false)}>
              {t.cancel}
            </Button>
            <Button type="submit" disabled={createMutation.isPending || updateMutation.isPending}>
              {editing ? t.saveChanges : t.create}
            </Button>
          </div>
        </form>
      </Modal>

      <Modal
        open={groupModalOpen}
        size="lg"
        title={t.clients.manageGroups}
        onClose={() => setGroupModalOpen(false)}
      >
        <div className="space-y-4">
          <div className="space-y-2">
            {groups.length === 0 ? (
              <div className="rounded-md border border-hairline bg-subtle p-4 text-center text-xs text-inkMuted">
                {t.clients.noGroups}
              </div>
            ) : (
              groups.map((g) => (
                <div
                  key={g.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-hairline bg-subtle px-3 py-2 text-xs"
                >
                  <div className="flex items-center gap-2">
                    <span className="h-3 w-3 rounded-full" style={{ backgroundColor: g.color || '#10b981' }} />
                    <span className="font-semibold text-ink">{g.name}</span>
                    <Badge tone="neutral">{g.client_count}</Badge>
                    {g.description && <span className="text-inkMuted">· {g.description}</span>}
                  </div>
                  <div className="flex items-center gap-1">
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => {
                        setEditingGroup(g);
                        setGrpName(g.name);
                        setGrpColor(g.color || GROUP_COLORS[0]);
                        setGrpDesc(g.description || '');
                        setGrpDefaultInbounds(g.default_inbound_ids ?? []);
                        setGrpError('');
                      }}
                    >
                      <Pencil className="h-3.5 w-3.5" />
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="text-rose-500"
                      onClick={() => {
                        if (window.confirm(`${t.confirmDelete} (${g.name})`)) {
                          deleteGroupMutation.mutate(g.id);
                        }
                      }}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </div>
              ))
            )}
          </div>

          <div className="space-y-3 border-t border-hairline pt-4">
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.clients.groupName}
                </label>
                <Input value={grpName} onChange={(e) => setGrpName(e.target.value)} placeholder="VIP" />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.clients.groupColor}
                </label>
                <div className="flex flex-wrap items-center gap-1.5 pt-1">
                  {GROUP_COLORS.map((c) => (
                    <button
                      key={c}
                      type="button"
                      onClick={() => setGrpColor(c)}
                      className={cn(
                        'h-6 w-6 rounded-full border-2 transition-transform',
                        grpColor === c ? 'scale-110 border-white ring-2 ring-emerald-500' : 'border-transparent',
                      )}
                      style={{ backgroundColor: c }}
                    />
                  ))}
                </div>
              </div>
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.groupDesc}
              </label>
              <Input value={grpDesc} onChange={(e) => setGrpDesc(e.target.value)} />
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.groupDefaultInbounds}
              </label>
              <InboundMultiPicker
                inbounds={inbounds}
                selectedIds={grpDefaultInbounds}
                onChange={setGrpDefaultInbounds}
                selectAllLabel={t.clients.selectAll}
                clearAllLabel={t.clients.clearAll}
                selectedLabel={t.clients.inboundsSelected}
              />
            </div>

            {grpError && (
              <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-400">
                {grpError}
              </div>
            )}

            <div className="flex justify-end gap-2">
              {editingGroup && (
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() => {
                    setEditingGroup(null);
                    setGrpName('');
                    setGrpDesc('');
                    setGrpDefaultInbounds([]);
                  }}
                >
                  {t.cancel}
                </Button>
              )}
              <Button
                type="button"
                disabled={!grpName.trim() || saveGroupMutation.isPending}
                onClick={() => saveGroupMutation.mutate()}
              >
                {editingGroup ? t.saveChanges : t.create}
              </Button>
            </div>
          </div>
        </div>
      </Modal>

      <Modal
        open={bulkModal !== ''}
        title={
          bulkModal === 'attach_inbounds'
            ? t.clients.bulkAttachInbounds
            : bulkModal === 'detach_inbounds'
              ? t.clients.bulkDetachInbounds
              : bulkModal === 'adjust_expiry'
                ? t.clients.bulkAdjustDays
                : bulkModal === 'adjust_traffic'
                  ? t.clients.bulkAdjustTraffic
                  : t.clients.bulkMoveGroup
        }
        onClose={() => setBulkModal('')}
      >
        <div className="space-y-4">
          {(bulkModal === 'attach_inbounds' || bulkModal === 'detach_inbounds') && (
            <InboundMultiPicker
              inbounds={inbounds}
              selectedIds={bulkInboundIds}
              onChange={setBulkInboundIds}
              selectAllLabel={t.clients.selectAll}
              clearAllLabel={t.clients.clearAll}
              selectedLabel={t.clients.inboundsSelected}
            />
          )}
          {bulkModal === 'adjust_expiry' && (
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.bulkDaysLabel}
              </label>
              <Input
                type="number"
                dir="ltr"
                className="font-mono"
                value={bulkDays}
                onChange={(e) => setBulkDays(e.target.value)}
              />
            </div>
          )}
          {bulkModal === 'adjust_traffic' && (
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.bulkTrafficLabel}
              </label>
              <UnitInput
                unit="GB"
                type="number"
                step="0.5"
                value={bulkTrafficGB}
                onChange={(e) => setBulkTrafficGB(e.target.value)}
              />
            </div>
          )}
          {bulkModal === 'set_group' && (
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.selectGroup}
              </label>
              <Select
                value={bulkTargetGroup}
                onChange={setBulkTargetGroup}
                options={[
                  { value: '', label: t.clients.noGroup },
                  ...groups.map((g) => ({ value: String(g.id), label: g.name })),
                ]}
              />
            </div>
          )}
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setBulkModal('')}>
              {t.cancel}
            </Button>
            <Button
              disabled={bulkMutation.isPending}
              onClick={() => {
                if (bulkModal === 'attach_inbounds' || bulkModal === 'detach_inbounds') {
                  bulkMutation.mutate({
                    action: bulkModal,
                    client_ids: selectedIds,
                    inbound_ids: bulkInboundIds,
                  });
                } else if (bulkModal === 'adjust_expiry') {
                  bulkMutation.mutate({
                    action: 'adjust_expiry',
                    client_ids: selectedIds,
                    days: Number(bulkDays),
                  });
                } else if (bulkModal === 'adjust_traffic') {
                  bulkMutation.mutate({
                    action: 'adjust_traffic',
                    client_ids: selectedIds,
                    traffic_gb: Number(bulkTrafficGB),
                  });
                } else if (bulkModal === 'set_group') {
                  bulkMutation.mutate({
                    action: 'set_group',
                    client_ids: selectedIds,
                    target_group_id: bulkTargetGroup ? Number(bulkTargetGroup) : 0,
                  });
                }
              }}
            >
              {t.clients.bulkApply} ({selectedIds.length})
            </Button>
          </div>
        </div>
      </Modal>

      <Modal open={exportModalOpen} size="lg" title={t.clients.exportTitle} onClose={() => setExportModalOpen(false)}>
        {exportData && (
          <div className="space-y-4">
            {exportData.configs.length > 1 && (
              <div className="flex flex-wrap gap-1.5 border-b border-hairline pb-3">
                {exportData.configs.map((cfg, idx) => (
                  <button
                    key={`${cfg.inbound_id ?? ''}-${cfg.host_id ?? idx}-${cfg.label}`}
                    type="button"
                    onClick={() => setExportIndex(idx)}
                    className={cn(
                      'inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors',
                      exportIndex === idx
                        ? 'border-accent bg-accent text-white'
                        : 'border-hairline bg-subtle text-inkSecondary hover:border-hairlineHover hover:text-ink',
                    )}
                  >
                    <span>{cfg.label}</span>
                    {cfg.is_remote && (
                      <span
                        className={cn(
                          'rounded px-1 py-0.5 text-[10px] font-semibold',
                          exportIndex === idx
                            ? 'bg-white/20 text-white'
                            : 'bg-teal-500/15 text-teal-600 dark:text-teal-400',
                        )}
                      >
                        {cfg.remote_panel_type === '3xui' ? '3x-ui' : 'MixGate'}
                      </span>
                    )}
                    {cfg.address && (
                      <span
                        dir="ltr"
                        className={cn(
                          'font-mono text-[10px]',
                          exportIndex === idx ? 'text-white/80' : 'text-inkMuted',
                        )}
                      >
                        {cfg.address}
                        {cfg.port ? `:${cfg.port}` : ''}
                      </span>
                    )}
                  </button>
                ))}
              </div>
            )}

            {(exportData.remote_bindings ?? []).length > 0 && (
              <div className="rounded-md border border-teal-500/25 bg-teal-500/5 px-3 py-2 text-xs">
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="font-semibold text-teal-700 dark:text-teal-300">
                    {t.nodes.linkedRemoteConfigs}
                  </span>
                  <Badge tone="emerald">{exportData.remote_bindings?.length}</Badge>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {(exportData.remote_bindings ?? []).map((b) => (
                    <Badge key={b.id} tone="neutral">
                      {b.node_panel_name} · {b.remote_email}
                    </Badge>
                  ))}
                </div>
              </div>
            )}

            {activeConfig && (() => {
              const proto =
                (activeConfig.is_remote ? activeConfig.remote_protocol : activeConfig.protocol) ||
                exportData.protocol;
              const isWG = !activeConfig.is_remote && (proto === 'wireguard' || proto === 'amneziawg');
              const isOvpn = !activeConfig.is_remote && proto === 'openvpn';
              const isMobileConfig =
                !activeConfig.is_remote && activeConfig.filename.toLowerCase().endsWith('.mobileconfig');
              const canDownloadFile = isWG || isOvpn || isMobileConfig;
              const downloadLabel = isOvpn ? t.clients.downloadOvpn : isWG ? t.clients.downloadConf : t.download;

              let securityLabel = (exportData.security || '').toUpperCase();
              let networkLabel = (exportData.network || '').toUpperCase();
              let missingRealityKey = false;
              if (activeConfig.share_uri && activeConfig.share_uri.includes('?')) {
                try {
                  const parsed = new URL(activeConfig.share_uri);
                  const secQ = parsed.searchParams.get('security');
                  const typeQ = parsed.searchParams.get('type');
                  if (secQ) securityLabel = secQ.toUpperCase();
                  if (typeQ) networkLabel = typeQ.toUpperCase();
                  if (secQ === 'reality' && (!parsed.searchParams.get('pbk') || !parsed.searchParams.get('sni'))) {
                    missingRealityKey = true;
                  }
                } catch {
                }
              }
              const warnings = [...(exportData.warnings ?? [])];
              if (missingRealityKey && warnings.length === 0) {
                warnings.push(t.clients.missingRealityKeysWarn);
              }

              return (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-hairline bg-panel px-3 py-2 text-xs">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge tone="emerald">{String(proto).toUpperCase()}</Badge>
                      {securityLabel && securityLabel !== 'NONE' && (
                        <Badge tone={securityLabel === 'REALITY' ? 'amber' : 'neutral'}>{securityLabel}</Badge>
                      )}
                      {securityLabel === 'NONE' && <Badge tone="neutral">NONE</Badge>}
                      {networkLabel && <Badge tone="neutral">{networkLabel}</Badge>}
                      {activeConfig.label && (
                        <span className="ms-1 font-medium text-ink">{activeConfig.label}</span>
                      )}
                    </div>
                    {activeConfig.address && (
                      <span dir="ltr" className="font-mono text-emerald-600 dark:text-emerald-400">
                        {activeConfig.address}
                        {activeConfig.port ? `:${activeConfig.port}` : ''}
                      </span>
                    )}
                  </div>

                  {warnings.length > 0 && (
                    <div className="flex items-start gap-2 rounded-md border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300">
                      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                      <div className="space-y-0.5">
                        {warnings.map((w, idx) => (
                          <div key={idx}>{w}</div>
                        ))}
                      </div>
                    </div>
                  )}

                  {qrUrl && (
                    <div className="flex justify-center rounded-lg border border-hairline bg-subtle p-4">
                      <img src={qrUrl} alt="Client QR" className="h-52 w-52 rounded-md bg-white p-2" />
                    </div>
                  )}

                  <div className="space-y-2">
                    <pre
                      dir="ltr"
                      className="max-h-40 overflow-auto rounded-md border border-hairline bg-panel p-3 font-mono text-[11px] leading-relaxed text-emerald-600 dark:text-emerald-400 whitespace-pre-wrap break-all"
                    >
                      {activeConfig.content}
                    </pre>
                    <div className="flex flex-wrap justify-end gap-2">
                      <Button
                        size="sm"
                        variant={copiedKey === 'cfg' ? 'primary' : 'secondary'}
                        onClick={() => handleCopy('cfg', activeConfig.content)}
                      >
                        {copiedKey === 'cfg' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                        {copiedKey === 'cfg' ? t.copied : t.copy}
                      </Button>
                      {canDownloadFile && (
                        <Button
                          size="sm"
                          variant="primary"
                          onClick={() => handleDownload(activeConfig.filename, activeConfig.content)}
                        >
                          <Download className="h-3.5 w-3.5" />
                          {downloadLabel}
                        </Button>
                      )}
                    </div>
                  </div>
                </div>
              );
            })()}

            <div className="border-t border-hairline pt-3">
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.clients.subLink}</label>
              <div className="flex flex-wrap gap-2">
                <Input dir="ltr" readOnly value={exportData.sub_url} className="min-w-[220px] flex-1 font-mono text-xs" />
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => handleCopy('sub', exportData.sub_url)}
                >
                  {copiedKey === 'sub' ? (
                    <Check className="h-3.5 w-3.5 text-emerald-500" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  {copiedKey === 'sub' ? t.copied : t.clients.copySubLink}
                </Button>
                <a
                  href={exportData.sub_page_url || `${exportData.sub_url}?format=html`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center justify-center gap-1.5 rounded-md border border-emerald-600/20 bg-accent px-2.5 py-1.5 text-xs font-medium text-white transition-colors hover:bg-accentHover"
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  {t.clients.openSubPage}
                </a>
              </div>
            </div>
          </div>
        )}
      </Modal>

      <ClientInfoDrawer
        client={infoClient}
        onClose={() => setInfoClientId(null)}
        onEdit={(cl) => {
          setInfoClientId(null);
          openEdit(cl);
        }}
        onToggle={(cl) => toggleMutation.mutate(cl.id)}
        onResetTraffic={(cl) => resetMutation.mutate(cl.id)}
        onAddDays={(cl, days) =>
          bulkMutation.mutate({
            action: 'adjust_expiry',
            client_ids: [cl.id],
            days,
          })
        }
        canEdit={canEdit}
      />
    </div>
  );
}
