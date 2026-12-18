import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { KeyRound, Pencil, Plus, Trash2, Users } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { useI18n } from '../i18n/I18nContext';
import { bytesToGB, formatBytes, gbToBytes } from '../lib/utils';
import type { Admin, AdminPermissions } from '../types';
import { Badge, Button, Card, Input, Modal, UnitInput } from '../components/ui/Primitives';
import { Switch } from '../components/ui/Controls';

interface AdminsPageProps {
  currentAdmin: Admin;
}

const defaultPermissions: AdminPermissions = {
  allowed_nodes: [],
  allowed_inbounds: [],
  can_create_client: true,
  can_edit_client: true,
  can_delete_client: false,
  can_manage_nodes: false,
  can_view_stats: true,
  can_manage_inbounds: false,
  can_manage_hosts: false,
  can_manage_outbounds: false,
  can_manage_routing: false,
  can_view_docs: false,
};

interface AdminFormState {
  username: string;
  password: string;
  custom_path: string;
  traffic_limit_gb: string;
  max_clients: string;
  expires_at: string;
  enabled: boolean;
  permissions: AdminPermissions;
}

type BoolPermKey =
  | 'can_create_client'
  | 'can_edit_client'
  | 'can_delete_client'
  | 'can_manage_nodes'
  | 'can_view_stats'
  | 'can_manage_inbounds'
  | 'can_manage_hosts'
  | 'can_manage_outbounds'
  | 'can_manage_routing'
  | 'can_view_docs';

export function AdminsPage({ currentAdmin }: AdminsPageProps) {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<Admin | null>(null);
  const [resetTarget, setResetTarget] = useState<Admin | null>(null);
  const [resetPasswordVal, setResetPasswordVal] = useState('');
  const [formError, setFormError] = useState('');
  const [form, setForm] = useState<AdminFormState>({
    username: '',
    password: '',
    custom_path: '',
    traffic_limit_gb: '0',
    max_clients: '0',
    expires_at: '',
    enabled: true,
    permissions: { ...defaultPermissions },
  });

  const adminsQuery = useQuery({
    queryKey: ['admins'],
    queryFn: api.listAdmins,
    enabled: currentAdmin.role === 'super_admin',
  });

  const createMutation = useMutation({
    mutationFn: api.createAdmin,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['admins'] });
      setModalOpen(false);
    },
    onError: (err) => setFormError(err instanceof ApiError ? err.message : 'Failed to create admin'),
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, payload }: { id: number; payload: Parameters<typeof api.updateAdmin>[1] }) =>
      api.updateAdmin(id, payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['admins'] });
      setModalOpen(false);
    },
    onError: (err) => setFormError(err instanceof ApiError ? err.message : 'Failed to update admin'),
  });

  const deleteMutation = useMutation({
    mutationFn: api.deleteAdmin,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['admins'] }),
  });

  const resetPwdMutation = useMutation({
    mutationFn: ({ id, password }: { id: number; password: string }) =>
      api.resetAdminPassword(id, password),
    onSuccess: () => {
      setResetTarget(null);
      setResetPasswordVal('');
    },
    onError: (err) => setFormError(err instanceof ApiError ? err.message : 'Failed to reset password'),
  });

  const openCreate = () => {
    setEditing(null);
    setFormError('');
    setForm({
      username: '',
      password: '',
      custom_path: '/reseller1',
      traffic_limit_gb: '0',
      max_clients: '0',
      expires_at: '',
      enabled: true,
      permissions: { ...defaultPermissions },
    });
    setModalOpen(true);
  };

  const openEdit = (admin: Admin) => {
    setEditing(admin);
    setFormError('');
    setForm({
      username: admin.username,
      password: '',
      custom_path: admin.custom_path,
      traffic_limit_gb: String(bytesToGB(admin.traffic_limit_bytes)),
      max_clients: String(admin.max_clients),
      expires_at: admin.expires_at ? admin.expires_at.slice(0, 10) : '',
      enabled: admin.enabled,
      permissions: { ...defaultPermissions, ...admin.permissions },
    });
    setModalOpen(true);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError('');
    const trafficBytes = gbToBytes(Number(form.traffic_limit_gb) || 0);
    const maxClients = Math.max(0, Math.floor(Number(form.max_clients) || 0));
    const expiresAt = form.expires_at.trim() ? form.expires_at.trim() : null;

    if (editing) {
      updateMutation.mutate({
        id: editing.id,
        payload: {
          username: form.username.trim(),
          custom_path: form.custom_path.trim(),
          permissions: form.permissions,
          traffic_limit_bytes: trafficBytes,
          max_clients: maxClients,
          expires_at: expiresAt,
          enabled: form.enabled,
        },
      });
    } else {
      createMutation.mutate({
        username: form.username.trim(),
        password: form.password,
        custom_path: form.custom_path.trim(),
        permissions: form.permissions,
        traffic_limit_bytes: trafficBytes,
        max_clients: maxClients,
        expires_at: expiresAt,
        enabled: form.enabled,
      });
    }
  };

  const togglePerm = (key: BoolPermKey) => {
    setForm((prev) => ({
      ...prev,
      permissions: {
        ...prev.permissions,
        [key]: !prev.permissions[key],
      },
    }));
  };

  const permLabels: [BoolPermKey, string][] = [
    ['can_view_stats', t.admins.permViewStats],
    ['can_create_client', t.admins.permCreateClient],
    ['can_edit_client', t.admins.permEditClient],
    ['can_delete_client', t.admins.permDeleteClient],
    ['can_manage_inbounds', t.admins.permManageInbounds],
    ['can_manage_hosts', t.admins.permManageHosts],
    ['can_manage_nodes', t.admins.permManageNodes],
    ['can_manage_outbounds', t.admins.permManageOutbounds],
    ['can_manage_routing', t.admins.permManageRouting],
    ['can_view_docs', t.admins.permViewDocs],
  ];

  const admins = adminsQuery.data?.admins ?? [];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-ink">{t.admins.title}</h1>
          <p className="mt-0.5 text-xs text-inkMuted">{t.admins.subtitle}</p>
        </div>
        <Button size="sm" onClick={openCreate}>
          <Plus className="h-3.5 w-3.5" />
          {t.admins.newAdmin}
        </Button>
      </div>

      <div className="grid gap-3.5 md:grid-cols-2 xl:grid-cols-3">
        {admins.map((admin) => {
          const trafficPct =
            admin.traffic_limit_bytes > 0
              ? Math.min(100, Math.round((admin.traffic_used_bytes / admin.traffic_limit_bytes) * 100))
              : 0;
          const clientPct =
            admin.max_clients > 0
              ? Math.min(100, Math.round((admin.client_count / admin.max_clients) * 100))
              : 0;

          return (
            <Card key={admin.id} className="flex flex-col justify-between p-4">
              <div className="space-y-3.5">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <h3 className="text-sm font-semibold text-ink">{admin.username}</h3>
                      <Badge tone={admin.role === 'super_admin' ? 'emerald' : 'neutral'}>
                        {admin.role === 'super_admin' ? t.superAdmin : t.reseller}
                      </Badge>
                    </div>
                    <div dir="ltr" className="mt-1 font-mono text-xs text-emerald-600 dark:text-emerald-400">
                      {admin.custom_path}
                    </div>
                  </div>
                  <Badge tone={admin.enabled ? 'emerald' : 'rose'}>
                    {admin.enabled ? t.active : t.disabled}
                  </Badge>
                </div>

                <div className="space-y-2.5 rounded-md border border-hairline bg-subtle p-3">
                  <div>
                    <div className="mb-1 flex items-center justify-between text-xs">
                      <span className="text-inkMuted">{t.admins.trafficUsage}</span>
                      <span dir="ltr" className="font-mono text-ink">
                        {formatBytes(admin.traffic_used_bytes)} /{' '}
                        {admin.traffic_limit_bytes === 0
                          ? t.unlimited
                          : formatBytes(admin.traffic_limit_bytes)}
                      </span>
                    </div>
                    <div className="h-1.5 overflow-hidden rounded-full bg-hairline">
                      <div
                        className="h-full rounded-full bg-emerald-500 transition-all"
                        style={{ width: `${admin.traffic_limit_bytes === 0 ? 12 : trafficPct}%` }}
                      />
                    </div>
                  </div>

                  <div>
                    <div className="mb-1 flex items-center justify-between text-xs">
                      <span className="flex items-center gap-1 text-inkMuted">
                        <Users className="h-3 w-3" /> {t.admins.clients}
                      </span>
                      <span dir="ltr" className="font-mono text-ink">
                        {admin.client_count} / {admin.max_clients === 0 ? t.unlimited : admin.max_clients}
                      </span>
                    </div>
                    <div className="h-1.5 overflow-hidden rounded-full bg-hairline">
                      <div
                        className="h-full rounded-full bg-teal-500 transition-all"
                        style={{ width: `${admin.max_clients === 0 ? 12 : clientPct}%` }}
                      />
                    </div>
                  </div>
                </div>

                <div className="flex flex-wrap gap-1.5">
                  {admin.totp_enabled && <Badge tone="emerald">2FA</Badge>}
                  {admin.expires_at && (
                    <Badge tone="amber">{admin.expires_at.slice(0, 10)}</Badge>
                  )}
                  {admin.permissions.can_view_stats && <Badge tone="neutral">{t.nav.info}</Badge>}
                  {admin.permissions.can_create_client && <Badge tone="neutral">{t.nav.client}</Badge>}
                  {admin.permissions.can_manage_inbounds && <Badge tone="neutral">{t.nav.inbound}</Badge>}
                  {admin.permissions.can_manage_nodes && <Badge tone="neutral">{t.nav.nodes}</Badge>}
                </div>
              </div>

              <div className="mt-4 flex items-center justify-end gap-1.5 border-t border-hairline pt-3">
                <Button size="sm" variant="secondary" onClick={() => openEdit(admin)}>
                  <Pencil className="h-3.5 w-3.5" />
                  {t.edit}
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => {
                    setFormError('');
                    setResetPasswordVal('');
                    setResetTarget(admin);
                  }}
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  {t.login.password}
                </Button>
                {admin.role !== 'super_admin' && (
                  <Button
                    size="sm"
                    variant="danger"
                    onClick={() => {
                      if (window.confirm(`${t.confirmDelete} (${admin.username})`)) {
                        deleteMutation.mutate(admin.id);
                      }
                    }}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                )}
              </div>
            </Card>
          );
        })}
      </div>

      <Modal
        open={modalOpen}
        title={editing ? `${t.admins.editAdmin}: ${editing.username}` : t.admins.createAdmin}
        onClose={() => setModalOpen(false)}
      >
        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="grid gap-3.5 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.login.username}</label>
              <Input
                required
                minLength={3}
                value={form.username}
                onChange={(e) => setForm({ ...form, username: e.target.value })}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.admins.customPath}</label>
              <Input
                required
                dir="ltr"
                className="font-mono"
                value={form.custom_path}
                onChange={(e) => setForm({ ...form, custom_path: e.target.value })}
                placeholder="/reseller1"
              />
            </div>
          </div>

          {!editing && (
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.admins.passwordMin}</label>
              <Input
                type="password"
                required
                minLength={8}
                value={form.password}
                onChange={(e) => setForm({ ...form, password: e.target.value })}
              />
            </div>
          )}

          <div className="grid gap-3.5 sm:grid-cols-3">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.admins.trafficLimitGB}
              </label>
              <UnitInput
                unit="GB"
                type="number"
                min={0}
                step="0.5"
                value={form.traffic_limit_gb}
                onChange={(e) => setForm({ ...form, traffic_limit_gb: e.target.value })}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.admins.maxClients}
              </label>
              <Input
                type="number"
                min={0}
                className="font-mono"
                value={form.max_clients}
                onChange={(e) => setForm({ ...form, max_clients: e.target.value })}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.admins.expiryOptional}
              </label>
              <Input
                type="date"
                value={form.expires_at}
                onChange={(e) => setForm({ ...form, expires_at: e.target.value })}
              />
            </div>
          </div>

          <div className="rounded-md border border-hairline bg-subtle p-3">
            <div className="mb-2 text-xs font-semibold text-ink">{t.admins.permissions}</div>
            <div className="grid gap-2 sm:grid-cols-2">
              {permLabels.map(([key, label]) => (
                <Switch
                  key={key}
                  checked={Boolean(form.permissions[key])}
                  onChange={() => togglePerm(key)}
                  label={label}
                />
              ))}
            </div>
          </div>

          <Switch
            checked={form.enabled}
            disabled={editing?.role === 'super_admin'}
            onChange={(val) => setForm({ ...form, enabled: val })}
            label={t.admins.accountEnabled}
          />

          {formError && (
            <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-400">
              {formError}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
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
        open={Boolean(resetTarget)}
        title={`${t.admins.resetPassword}: ${resetTarget?.username ?? ''}`}
        onClose={() => setResetTarget(null)}
      >
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (resetTarget) {
              resetPwdMutation.mutate({ id: resetTarget.id, password: resetPasswordVal });
            }
          }}
          className="space-y-4"
        >
          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {t.admins.newPasswordMin}
            </label>
            <Input
              type="password"
              required
              minLength={8}
              value={resetPasswordVal}
              onChange={(e) => setResetPasswordVal(e.target.value)}
            />
          </div>
          {formError && (
            <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-400">
              {formError}
            </div>
          )}
          <div className="flex justify-end gap-2">
            <Button type="button" variant="secondary" onClick={() => setResetTarget(null)}>
              {t.cancel}
            </Button>
            <Button type="submit" disabled={resetPwdMutation.isPending}>
              {t.admins.updatePassword}
            </Button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
