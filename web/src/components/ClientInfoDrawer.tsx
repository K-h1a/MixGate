import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import QRCode from 'qrcode';
import {
  ArrowDown,
  ArrowUp,
  CalendarPlus,
  Check,
  Clock,
  Copy,
  Edit3,
  Globe,
  HardDrive,
  Power,
  QrCode,
  RotateCcw,
  Shield,
  Wifi,
  X,
} from 'lucide-react';
import type { ClientItem } from '../types';
import { api } from '../lib/api';
import { copyToClipboard } from '../lib/clipboard';
import { formatBytes } from '../lib/utils';
import { useI18n } from '../i18n/I18nContext';
import { Badge, Button } from './ui/Primitives';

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
} {
  const now = Date.now();
  const expired = c.expiry_time ? new Date(c.expiry_time).getTime() < now : false;
  const depleted = c.traffic_limit_bytes > 0 && c.traffic_used_bytes >= c.traffic_limit_bytes;
  if (!c.enabled) {
    if (depleted) return { key: 'depleted', tone: 'rose' };
    if (expired) return { key: 'expired', tone: 'rose' };
    return { key: 'disabled', tone: 'neutral' };
  }
  if (depleted) return { key: 'depleted', tone: 'rose' };
  if (expired) return { key: 'expired', tone: 'rose' };
  if (c.on_hold && !c.first_connected_at) return { key: 'on_hold', tone: 'amber' };
  if (c.online) return { key: 'online', tone: 'emerald' };
  return { key: 'active', tone: 'emerald' };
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
      className="fixed inset-0 z-50 flex justify-end bg-black/45 p-3 backdrop-blur-md"
      onClick={onClose}
    >
      <aside
        onClick={(e) => e.stopPropagation()}
        className="glass-modal flex h-full w-full max-w-md flex-col overflow-hidden rounded-[24px]"
      >
        <div className="flex items-start justify-between gap-3 border-b border-hairline px-5 py-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="truncate text-base font-semibold text-ink">{client.email_or_name}</h2>
              <Badge tone={st.tone}>
                {st.key === 'online' && <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />}
                {statusLabels[st.key]}
              </Badge>
            </div>
            <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
              {client.group_name && (
                <span
                  className="inline-flex items-center gap-1 rounded-md border border-hairline bg-subtle px-2 py-0.5 text-[11px] font-medium text-inkSecondary"
                >
                  <span
                    className="h-2 w-2 rounded-full"
                    style={{ backgroundColor: client.group_color || '#10b981' }}
                  />
                  {client.group_name}
                </span>
              )}
              {client.note && (
                <span className="truncate text-xs text-inkMuted">{client.note}</span>
              )}
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1 text-inkMuted hover:bg-subtle hover:text-ink"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-4 overflow-y-auto px-5 py-4">
          <section className="rounded-lg border border-hairline bg-panel p-3.5">
            <div className="mb-2.5 flex items-center justify-between text-xs font-semibold text-ink">
              <span className="flex items-center gap-1.5">
                <Wifi className={`h-3.5 w-3.5 ${client.online ? 'text-emerald-500' : 'text-inkMuted'}`} />
                {isFa ? 'وضعیت اتصال زنده' : 'Live Activity'}
              </span>
              <span dir="ltr" className="font-mono text-[11px] text-inkMuted">
                {onlineIPs.length} / {client.max_devices} {isFa ? 'دستگاه' : 'devices'}
              </span>
            </div>
            <div className="grid grid-cols-2 gap-2 text-xs">
              <div className="rounded-md border border-hairline bg-subtle px-2.5 py-2">
                <div className="text-[11px] text-inkMuted">{isFa ? 'آخرین اتصال' : 'Last Online'}</div>
                <div dir="ltr" className="mt-0.5 font-mono text-[11px] text-ink">
                  {formatDateTime(client.last_online_at || client.last_handshake)}
                </div>
              </div>
              <div className="rounded-md border border-hairline bg-subtle px-2.5 py-2">
                <div className="text-[11px] text-inkMuted">{isFa ? 'آی‌پی‌های فعال' : 'Active IPs'}</div>
                <div dir="ltr" className="mt-0.5 font-mono text-[11px] text-ink">
                  {onlineIPs.length > 0 ? onlineIPs.join(', ') : '-'}
                </div>
              </div>
            </div>
          </section>

          <section className="rounded-lg border border-hairline bg-panel p-3.5">
            <div className="mb-2 flex items-center justify-between text-xs font-semibold text-ink">
              <span className="flex items-center gap-1.5">
                <HardDrive className="h-3.5 w-3.5 text-sky-500" />
                {isFa ? 'آمار ترافیک' : 'Traffic Telemetry'}
              </span>
              <span dir="ltr" className="font-mono text-xs text-inkSecondary">
                {formatBytes(totalUsed)} / {limit > 0 ? formatBytes(limit) : isFa ? 'نامحدود' : 'Unlimited'}
              </span>
            </div>

            <div className="mb-3 h-2 overflow-hidden rounded-full bg-subtle">
              <div
                className={`h-full rounded-full transition-all ${
                  pct >= 90 ? 'bg-rose-500' : pct >= 70 ? 'bg-amber-500' : 'bg-emerald-500'
                }`}
                style={{ width: `${limit > 0 ? pct : totalUsed > 0 ? 18 : 0}%` }}
              />
            </div>

            <div className="grid grid-cols-2 gap-2 text-xs">
              <div className="rounded-md border border-hairline bg-subtle px-2.5 py-2">
                <div className="flex items-center gap-1 text-[11px] text-inkMuted">
                  <ArrowUp className="h-3 w-3 text-sky-500" />
                  {isFa ? 'آپلود' : 'Upload'}
                </div>
                <div dir="ltr" className="mt-0.5 font-mono text-xs font-semibold text-ink">
                  {formatBytes(uploadBytes)}
                </div>
              </div>
              <div className="rounded-md border border-hairline bg-subtle px-2.5 py-2">
                <div className="flex items-center gap-1 text-[11px] text-inkMuted">
                  <ArrowDown className="h-3 w-3 text-emerald-500" />
                  {isFa ? 'دانلود' : 'Download'}
                </div>
                <div dir="ltr" className="mt-0.5 font-mono text-xs font-semibold text-ink">
                  {formatBytes(downloadBytes)}
                </div>
              </div>
              <div className="rounded-md border border-hairline bg-subtle px-2.5 py-2">
                <div className="text-[11px] text-inkMuted">{isFa ? 'مصرف کل' : 'Total Used'}</div>
                <div dir="ltr" className="mt-0.5 font-mono text-xs font-semibold text-ink">
                  {formatBytes(totalUsed)}
                </div>
              </div>
              <div className="rounded-md border border-hairline bg-subtle px-2.5 py-2">
                <div className="text-[11px] text-inkMuted">{isFa ? 'باقی‌مانده' : 'Remaining'}</div>
                <div dir="ltr" className="mt-0.5 font-mono text-xs font-semibold text-ink">
                  {remaining < 0 ? (isFa ? 'نامحدود' : 'Unlimited') : formatBytes(remaining)}
                </div>
              </div>
            </div>

            {attached.length > 0 && (
              <div className="mt-3 space-y-1.5 border-t border-hairline pt-2.5">
                <div className="text-[11px] font-medium text-inkMuted">
                  {isFa ? 'تفکیک ترافیک هر اینباند' : 'Per-Inbound Breakdown'}
                </div>
                {attached.map((ai) => {
                  const up = ai.upload_bytes ?? ai.last_tx_bytes ?? 0;
                  const down = ai.download_bytes ?? ai.last_rx_bytes ?? 0;
                  return (
                    <div
                      key={ai.id}
                      className="flex items-center justify-between gap-2 rounded-md border border-hairline bg-subtle px-2.5 py-1.5 text-xs"
                    >
                      <div className="flex min-w-0 items-center gap-1.5">
                        <Badge tone="neutral">{(ai.inbound_protocol || '').toUpperCase()}</Badge>
                        <span className="truncate font-medium text-ink">{ai.inbound_tag}</span>
                      </div>
                      <div dir="ltr" className="shrink-0 font-mono text-[11px] text-inkMuted">
                        ↑{formatBytes(up)} · ↓{formatBytes(down)}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          <section className="rounded-lg border border-hairline bg-panel p-3.5">
            <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-ink">
              <Clock className="h-3.5 w-3.5 text-amber-500" />
              {isFa ? 'چرخه زمانی' : 'Lifecycle Dates'}
            </div>
            <div className="space-y-1.5 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-inkMuted">{isFa ? 'تاریخ ایجاد' : 'Created At'}</span>
                <span dir="ltr" className="font-mono text-inkSecondary">
                  {formatDateTime(client.created_at)}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-inkMuted">{isFa ? 'اولین اتصال' : 'Activated At'}</span>
                <span dir="ltr" className="font-mono text-inkSecondary">
                  {client.first_connected_at
                    ? formatDateTime(client.first_connected_at)
                    : client.on_hold
                      ? isFa
                        ? 'در انتظار اولین اتصال'
                        : 'Pending first connect'
                      : '-'}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-inkMuted">{isFa ? 'انقضا' : 'Expiry'}</span>
                <span dir="ltr" className="font-mono text-ink">
                  {client.expiry_time ? formatDateTime(client.expiry_time) : isFa ? 'نامحدود' : 'Unlimited'}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-inkMuted">{isFa ? 'زمان باقی‌مانده' : 'Countdown'}</span>
                <Badge tone={st.key === 'expired' ? 'rose' : 'emerald'}>
                  {client.on_hold && !client.first_connected_at && client.on_hold_duration_sec > 0
                    ? `${Math.round(client.on_hold_duration_sec / 86400)}d (${isFa ? 'آماده' : 'on-hold'})`
                    : formatCountdown(client.expiry_time, isFa)}
                </Badge>
              </div>
            </div>
          </section>

          <section className="rounded-lg border border-hairline bg-panel p-3.5">
            <div className="mb-2 flex items-center justify-between">
              <span className="flex items-center gap-1.5 text-xs font-semibold text-ink">
                <Globe className="h-3.5 w-3.5 text-emerald-500" />
                {isFa ? 'لینک اشتراک و QR' : 'Subscription & QR'}
              </span>
              {subUrl && (
                <div className="flex items-center gap-1.5">
                  <Button size="sm" variant="secondary" onClick={() => handleCopy(subUrl, 'sub')}>
                    {copiedKey === 'sub' ? <Check className="h-3 w-3 text-emerald-500" /> : <Copy className="h-3 w-3" />}
                    {isFa ? 'کپی لینک' : 'Copy Sub'}
                  </Button>
                  <Button size="sm" variant="secondary" onClick={() => setShowQR((v) => !v)}>
                    <QrCode className="h-3 w-3" />
                    QR
                  </Button>
                </div>
              )}
            </div>
            {subUrl && (
              <div
                dir="ltr"
                className="truncate rounded-md border border-hairline bg-subtle px-2.5 py-1.5 font-mono text-[11px] text-inkSecondary"
              >
                {subUrl}
              </div>
            )}
            {showQR && qrDataUrl && (
              <div className="mt-3 flex justify-center rounded-lg border border-hairline bg-white p-3">
                <img src={qrDataUrl} alt="Subscription QR" className="h-44 w-44" />
              </div>
            )}
          </section>

          <section className="rounded-lg border border-hairline bg-panel p-3.5">
            <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-ink">
              <Shield className="h-3.5 w-3.5 text-emerald-500" />
              {isFa ? 'اینباندهای متصل' : 'Attached Inbounds'} ({attached.length})
            </div>
            <div className="flex flex-wrap gap-1.5">
              {attached.length > 0 ? (
                attached.map((ai) => (
                  <Badge key={ai.id} tone="neutral">
                    {ai.inbound_tag} · {(ai.inbound_protocol || '').toUpperCase()}
                  </Badge>
                ))
              ) : (
                <Badge tone="neutral">{client.inbound_tag}</Badge>
              )}
            </div>
          </section>
        </div>

        {canEdit && (
          <div className="grid grid-cols-2 gap-2 border-t border-hairline bg-panel px-5 py-3">
            <Button size="sm" variant="secondary" onClick={() => onResetTraffic(client)}>
              <RotateCcw className="h-3.5 w-3.5" />
              {isFa ? 'ریست ترافیک' : 'Reset Traffic'}
            </Button>
            <Button size="sm" variant="secondary" onClick={() => onAddDays(client, 30)}>
              <CalendarPlus className="h-3.5 w-3.5 text-emerald-500" />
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
