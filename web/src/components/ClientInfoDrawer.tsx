import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import QRCode from 'qrcode';
import {
  CalendarPlus,
  Check,
  Copy,
  Edit3,
  Power,
  QrCode,
  RotateCcw,
  X,
} from 'lucide-react';
import type { ClientItem } from '../types';
import { api } from '../lib/api';
import { copyToClipboard } from '../lib/clipboard';
import { formatBytes } from '../lib/utils';
import { useI18n } from '../i18n/I18nContext';
import { Badge, Button, StatusDot } from './ui/Primitives';

interface ClientInfoDrawerProps {
  client: ClientItem | null;
  onClose: () => void;
  onEdit: (client: ClientItem) => void;
  onToggle: (client: ClientItem) => void;
  onResetTraffic: (client: ClientItem) => void;
  onAddDays: (client: ClientItem, days: number) => void;
  canEdit: boolean;
}

function getClientLifecycleStatus(c: ClientItem): {
  key: 'online' | 'active' | 'on_hold' | 'expired' | 'depleted' | 'disabled';
  tone: 'emerald' | 'amber' | 'rose' | 'neutral';
  dot: 'ok' | 'warn' | 'bad' | 'muted';
} {
  const now = Date.now();
  const expired = c.expiry_time ? new Date(c.expiry_time).getTime() < now : false;
  const depleted = c.traffic_limit_bytes > 0 && c.traffic_used_bytes >= c.traffic_limit_bytes;
  if (!c.enabled) {
    if (depleted) return { key: 'depleted', tone: 'rose', dot: 'bad' };
    if (expired) return { key: 'expired', tone: 'rose', dot: 'bad' };
    return { key: 'disabled', tone: 'neutral', dot: 'muted' };
  }
  if (depleted) return { key: 'depleted', tone: 'rose', dot: 'bad' };
  if (expired) return { key: 'expired', tone: 'rose', dot: 'bad' };
  if (c.on_hold && !c.first_connected_at) return { key: 'on_hold', tone: 'amber', dot: 'warn' };
  if (c.online) return { key: 'online', tone: 'emerald', dot: 'ok' };
  return { key: 'active', tone: 'emerald', dot: 'ok' };
}

function formatCountdown(iso: string | null, isFa: boolean): string {
  if (!iso) return isFa ? 'نامحدود' : 'No expiry';
  const diffMs = new Date(iso).getTime() - Date.now();
  if (diffMs <= 0) return isFa ? 'منقضی شده' : 'Expired';
  const totalHours = Math.floor(diffMs / 3600000);
  const days = Math.floor(totalHours / 24);
  const hours = totalHours % 24;
  if (days > 0) return isFa ? `${days} روز و ${hours} ساعت مانده` : `${days}d ${hours}h left`;
  const mins = Math.max(1, Math.floor((diffMs % 3600000) / 60000));
  return isFa ? `${hours} ساعت و ${mins} دقیقه مانده` : `${hours}h ${mins}m left`;
}

function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString([], {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
}

export function ClientInfoDrawer({
  client,
  onClose,
  onEdit,
  onToggle,
  onResetTraffic,
  onAddDays,
  canEdit,
}: ClientInfoDrawerProps) {
  const { lang } = useI18n();
  const isFa = lang === 'fa';
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [showQR, setShowQR] = useState(false);
  const [qrDataUrl, setQrDataUrl] = useState('');

  const exportQuery = useQuery({
    queryKey: ['client-export-drawer', client?.id],
    queryFn: () => api.exportClient(client!.id),
    enabled: Boolean(client),
  });

  const subUrl = exportQuery.data?.sub_url || '';

  useEffect(() => {
    if (!showQR || !subUrl) {
      setQrDataUrl('');
      return;
    }
    let active = true;
    QRCode.toDataURL(subUrl, { width: 200, margin: 1 })
      .then((url) => {
        if (active) setQrDataUrl(url);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [showQR, subUrl]);

  useEffect(() => {
    if (!client) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [client, onClose]);

  if (!client) return null;

  const st = getClientLifecycleStatus(client);
  const statusLabels: Record<string, string> = isFa
    ? {
        online: 'آنلاین',
        active: 'فعال',
        on_hold: 'آماده شروع',
        expired: 'منقضی',
        depleted: 'اتمام حجم',
        disabled: 'غیرفعال',
      }
    : {
        online: 'Online',
        active: 'Active',
        on_hold: 'On-Hold',
        expired: 'Expired',
        depleted: 'Depleted',
        disabled: 'Disabled',
      };

  const uploadBytes = client.upload_bytes ?? client.last_tx_bytes ?? 0;
  const downloadBytes = client.download_bytes ?? client.last_rx_bytes ?? 0;
  const totalUsed = client.traffic_used_bytes;
  const limit = client.traffic_limit_bytes;
  const remaining = limit > 0 ? Math.max(0, limit - totalUsed) : -1;
  const pct = limit > 0 ? Math.min(100, Math.round((totalUsed / limit) * 100)) : 0;
  const onlineIPs = client.online_ips ?? [];
  const onlineIPNodes = client.online_ip_nodes ?? [];
  const onlineDeviceCount = client.online_device_count ?? onlineIPs.length;
  const maxDevices = client.max_devices ?? 0;
  const deviceTone: 'emerald' | 'amber' | 'rose' | 'neutral' =
    maxDevices > 0 && onlineDeviceCount > maxDevices
      ? 'rose'
      : maxDevices > 0 && onlineDeviceCount === maxDevices
        ? 'amber'
        : onlineDeviceCount > 0
          ? 'emerald'
          : 'neutral';
  const attached = client.attached_inbounds ?? [];

  const handleCopy = async (text: string, key: string) => {
    const ok = await copyToClipboard(text);
    if (ok) {
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1500);
    }
  };

  return (
    <div
      className="backdrop-fade fixed inset-0 z-50 flex justify-end bg-[var(--overlay)]"
      onClick={onClose}
    >
      <aside
        onClick={(e) => e.stopPropagation()}
        className="sheet-slide flex h-full w-full max-w-md flex-col border-s border-hairline bg-surface"
      >
        <div className="flex h-14 shrink-0 items-center justify-between gap-3 border-b border-hairline px-5">
          <div className="flex min-w-0 items-center gap-2">
            <StatusDot tone={st.dot} />
            <h2 className="truncate text-sm font-semibold text-ink">{client.email_or_name}</h2>
            <Badge tone={st.tone}>{statusLabels[st.key]}</Badge>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg text-inkMuted hover:bg-subtle hover:text-ink"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-5 overflow-y-auto px-5 py-4 text-xs">
          {(client.group_name || client.note) && (
            <div className="flex flex-wrap items-center gap-2">
              {client.group_name && (
                <span className="inline-flex items-center gap-1.5 rounded-md border border-hairline bg-subtle px-2 py-0.5 text-[11px] font-medium text-inkSecondary">
                  <span
                    className="h-2 w-2 rounded-full"
                    style={{ backgroundColor: client.group_color || '#10b981' }}
                  />
                  {client.group_name}
                </span>
              )}
              {client.note && <span className="text-inkMuted">{client.note}</span>}
            </div>
          )}

          <div>
            <div className="mb-2 text-[11px] font-medium uppercase tracking-wider text-inkMuted">
              {isFa ? 'وضعیت اتصال' : 'Connection'}
            </div>
            <div className="divide-y divide-hairline overflow-hidden rounded-xl border border-hairline bg-inset">
              <div className="flex items-center justify-between px-3.5 py-2.5">
                <span className="text-inkMuted">{isFa ? 'وضعیت' : 'Status'}</span>
                <Badge tone={st.tone} dot>
                  {statusLabels[st.key]}
                </Badge>
              </div>
              <div className="flex items-center justify-between px-3.5 py-2.5">
                <span className="text-inkMuted">{isFa ? 'دستگاه‌های متصل' : 'Connected Devices'}</span>
                <div className="flex items-center gap-1.5">
                  {client.throttled && (
                    <Badge tone="rose">{isFa ? 'محدود شده' : 'Throttled'}</Badge>
                  )}
                  <Badge tone={deviceTone}>
                    <span dir="ltr" className="font-mono">
                      {onlineDeviceCount} / {maxDevices > 0 ? maxDevices : '∞'}
                    </span>
                  </Badge>
                </div>
              </div>
              <div className="flex items-center justify-between px-3.5 py-2.5">
                <span className="text-inkMuted">{isFa ? 'آخرین اتصال' : 'Last Online'}</span>
                <span dir="ltr" className="font-mono text-inkSecondary">
                  {formatDateTime(client.last_online_at || client.last_handshake)}
                </span>
              </div>
              <div className="px-3.5 py-2.5">
                <div className="mb-1.5 text-inkMuted">{isFa ? 'آی‌پی‌های فعال' : 'Live IPs'}</div>
                {onlineIPNodes.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    {onlineIPNodes.map((entry, idx) => (
                      <span
                        key={`${entry.ip}-${entry.node_id}-${idx}`}
                        dir="ltr"
                        className="inline-flex items-center gap-1.5 rounded-md border border-hairline bg-surface px-2 py-0.5 font-mono text-[11px] text-ink"
                      >
                        <StatusDot tone="ok" />
                        <span>{entry.ip}</span>
                        {entry.node_name && (
                          <span className="text-[10px] text-inkMuted">({entry.node_name})</span>
                        )}
                      </span>
                    ))}
                  </div>
                ) : onlineIPs.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    {onlineIPs.map((ip) => (
                      <span
                        key={ip}
                        dir="ltr"
                        className="inline-flex items-center gap-1.5 rounded-md border border-hairline bg-surface px-2 py-0.5 font-mono text-[11px] text-ink"
                      >
                        <StatusDot tone="ok" />
                        {ip}
                      </span>
                    ))}
                  </div>
                ) : client.online && onlineDeviceCount > 0 ? (
                  <span className="text-[11px] text-inkMuted">
                    {isFa ? 'آی‌پی در دسترس نیست (PROXY Protocol را فعال کنید)' : 'IP unavailable (enable PROXY Protocol)'}
                  </span>
                ) : (
                  <span dir="ltr" className="font-mono text-inkMuted">
                    -
                  </span>
                )}
              </div>
            </div>
          </div>

          <div>
            <div className="mb-2 flex items-center justify-between text-[11px] font-medium uppercase tracking-wider text-inkMuted">
              <span>{isFa ? 'ترافیک' : 'Traffic'}</span>
              <span dir="ltr" className="font-mono text-inkSecondary">
                {formatBytes(totalUsed)} / {limit > 0 ? formatBytes(limit) : '∞'}
              </span>
            </div>
            <div className="mb-2.5 h-1 overflow-hidden rounded-full bg-hairline">
              <div
                className={`h-full rounded-full transition-all ${
                  pct >= 90 ? 'bg-bad' : pct >= 75 ? 'bg-warn' : 'bg-accent'
                }`}
                style={{ width: `${limit > 0 ? pct : totalUsed > 0 ? 15 : 0}%` }}
              />
            </div>
            <div className="divide-y divide-hairline overflow-hidden rounded-xl border border-hairline bg-inset">
              <div className="flex items-center justify-between px-3.5 py-2.5">
                <span className="text-inkMuted">{isFa ? 'آپلود' : 'Upload'}</span>
                <span dir="ltr" className="font-mono text-ink">
                  ↑ {formatBytes(uploadBytes)}
                </span>
              </div>
              <div className="flex items-center justify-between px-3.5 py-2.5">
                <span className="text-inkMuted">{isFa ? 'دانلود' : 'Download'}</span>
                <span dir="ltr" className="font-mono text-ink">
                  ↓ {formatBytes(downloadBytes)}
                </span>
              </div>
              <div className="flex items-center justify-between px-3.5 py-2.5">
                <span className="text-inkMuted">{isFa ? 'باقی‌مانده' : 'Remaining'}</span>
                <span dir="ltr" className="font-mono font-semibold text-ink">
                  {remaining < 0 ? (isFa ? 'نامحدود' : 'Unlimited') : formatBytes(remaining)}
                </span>
              </div>
            </div>
          </div>

          <div>
            <div className="mb-2 text-[11px] font-medium uppercase tracking-wider text-inkMuted">
              {isFa ? 'انقضا و زمان' : 'Lifecycle'}
            </div>
            <div className="divide-y divide-hairline overflow-hidden rounded-xl border border-hairline bg-inset">
              <div className="flex items-center justify-between px-3.5 py-2.5">
                <span className="text-inkMuted">{isFa ? 'شمارش معکوس' : 'Countdown'}</span>
                <Badge tone={st.key === 'expired' ? 'rose' : 'neutral'}>
                  {client.on_hold && !client.first_connected_at && client.on_hold_duration_sec > 0
                    ? `${Math.round(client.on_hold_duration_sec / 86400)}d (${isFa ? 'آماده' : 'on-hold'})`
                    : formatCountdown(client.expiry_time, isFa)}
                </Badge>
              </div>
              <div className="flex items-center justify-between px-3.5 py-2.5">
                <span className="text-inkMuted">{isFa ? 'تاریخ انقضا' : 'Expires'}</span>
                <span dir="ltr" className="font-mono text-ink">
                  {client.expiry_time ? formatDateTime(client.expiry_time) : isFa ? 'نامحدود' : 'Unlimited'}
                </span>
              </div>
              <div className="flex items-center justify-between px-3.5 py-2.5">
                <span className="text-inkMuted">{isFa ? 'اولین اتصال' : 'Activated'}</span>
                <span dir="ltr" className="font-mono text-inkSecondary">
                  {client.first_connected_at
                    ? formatDateTime(client.first_connected_at)
                    : client.on_hold
                      ? isFa
                        ? 'در انتظار اتصال'
                        : 'Pending first connect'
                      : '-'}
                </span>
              </div>
              <div className="flex items-center justify-between px-3.5 py-2.5">
                <span className="text-inkMuted">{isFa ? 'ایجاد شده' : 'Created'}</span>
                <span dir="ltr" className="font-mono text-inkSecondary">
                  {formatDateTime(client.created_at)}
                </span>
              </div>
            </div>
          </div>

          {subUrl && (
            <div>
              <div className="mb-2 flex items-center justify-between">
                <span className="text-[11px] font-medium uppercase tracking-wider text-inkMuted">
                  {isFa ? 'لینک اشتراک' : 'Subscription'}
                </span>
                <div className="flex items-center gap-1.5">
                  <Button size="sm" variant="secondary" onClick={() => handleCopy(subUrl, 'sub')}>
                    {copiedKey === 'sub' ? (
                      <Check className="h-3 w-3 text-accent" />
                    ) : (
                      <Copy className="h-3 w-3" />
                    )}
                    {isFa ? 'کپی' : 'Copy'}
                  </Button>
                  <Button size="sm" variant="secondary" onClick={() => setShowQR((v) => !v)}>
                    <QrCode className="h-3 w-3" />
                    QR
                  </Button>
                </div>
              </div>
              <div
                dir="ltr"
                className="truncate rounded-lg border border-hairline bg-inset px-3 py-2 font-mono text-[11px] text-inkSecondary"
              >
                {subUrl}
              </div>
              {showQR && qrDataUrl && (
                <div className="mt-2.5 flex justify-center rounded-xl border border-hairline bg-white p-3">
                  <img src={qrDataUrl} alt="Subscription QR" className="h-44 w-44" />
                </div>
              )}
            </div>
          )}

          <div>
            <div className="mb-2 text-[11px] font-medium uppercase tracking-wider text-inkMuted">
              {isFa ? 'اینباندهای متصل' : 'Attached Inbounds'} ({attached.length || 1})
            </div>
            <div className="divide-y divide-hairline overflow-hidden rounded-xl border border-hairline bg-inset">
              {attached.length > 0 ? (
                attached.map((ai) => {
                  const up = ai.upload_bytes ?? ai.last_tx_bytes ?? 0;
                  const down = ai.download_bytes ?? ai.last_rx_bytes ?? 0;
                  return (
                    <div key={ai.id} className="flex items-center justify-between gap-2 px-3.5 py-2">
                      <div className="flex min-w-0 items-center gap-1.5">
                        <Badge tone="neutral">{(ai.inbound_protocol || '').toUpperCase()}</Badge>
                        <span className="truncate font-medium text-ink">{ai.inbound_tag}</span>
                      </div>
                      <span dir="ltr" className="shrink-0 font-mono text-[11px] text-inkMuted">
                        ↑{formatBytes(up)} · ↓{formatBytes(down)}
                      </span>
                    </div>
                  );
                })
              ) : (
                <div className="px-3.5 py-2 font-medium text-ink">{client.inbound_tag}</div>
              )}
            </div>
          </div>
        </div>

        {canEdit && (
          <div className="grid shrink-0 grid-cols-2 gap-2 border-t border-hairline bg-sidebar px-5 py-3">
            <Button size="sm" variant="secondary" onClick={() => onResetTraffic(client)}>
              <RotateCcw className="h-3.5 w-3.5" />
              {isFa ? 'ریست ترافیک' : 'Reset Traffic'}
            </Button>
            <Button size="sm" variant="secondary" onClick={() => onAddDays(client, 30)}>
              <CalendarPlus className="h-3.5 w-3.5" />
              {isFa ? '+۳۰ روز' : '+30 Days'}
            </Button>
            <Button size="sm" variant="secondary" onClick={() => onToggle(client)}>
              <Power className="h-3.5 w-3.5" />
              {client.enabled ? (isFa ? 'غیرفعال کردن' : 'Disable') : isFa ? 'فعال کردن' : 'Enable'}
            </Button>
            <Button
              size="sm"
              variant="primary"
              onClick={() => {
                onClose();
                onEdit(client);
              }}
            >
              <Edit3 className="h-3.5 w-3.5" />
              {isFa ? 'ویرایش' : 'Edit'}
            </Button>
          </div>
        )}
      </aside>
    </div>
  );
}
