import React, { useEffect, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import QRCode from 'qrcode';
import {
  AlertTriangle,
  ArchiveRestore,
  Bot,
  Check,
  CheckCircle2,
  Code2,
  Copy,
  DatabaseBackup,
  Download,
  ExternalLink,
  Eye,
  FileCode2,
  Globe,
  Link2,
  Lock,
  Monitor,
  Plus,
  RotateCcw,
  Send,
  ShieldCheck,
  Smartphone,
  Sparkles,
  Trash2,
  Upload,
  Webhook,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { copyToClipboard } from '../lib/clipboard';
import { useI18n } from '../i18n/I18nContext';
import { cn } from '../lib/utils';
import type { Admin, SSLMode, SubTheme, TelegramSettings } from '../types';
import { Badge, Button, Card, Input, Modal } from '../components/ui/Primitives';
import { Switch, Tabs } from '../components/ui/Controls';
import { DateDurationPicker } from '../components/ui/DateDurationPicker';
import { Select } from '../components/ui/Select';
import { MultiSelect, TagChips } from '../components/ui/MultiSelect';

interface SettingsPageProps {
  currentAdmin: Admin;
  onAdminUpdated: () => void;
}

type SettingsTab =
  | 'general'
  | 'sub'
  | 'ssl'
  | 'api'
  | 'telegram'
  | 'backup'
  | 'security';

const TIMEZONE_OPTIONS = [
  { value: 'UTC', label: 'UTC (+00:00)' },
  { value: '+03:30', label: 'Asia/Tehran (+03:30)' },
  { value: '+01:00', label: 'CET (+01:00)' },
  { value: '+02:00', label: 'EET (+02:00)' },
  { value: '+03:00', label: 'UTC+03:00 (+03:00)' },
  { value: '+04:00', label: 'Gulf (+04:00)' },
  { value: '+05:30', label: 'IST (+05:30)' },
  { value: '+08:00', label: 'UTC+08:00 (+08:00)' },
  { value: '-05:00', label: 'EST (-05:00)' },
  { value: '-08:00', label: 'PST (-08:00)' },
];

const BACKUP_TIMEZONE_OPTIONS = [
  { value: 'Asia/Tehran', label: 'Asia/Tehran (UTC+03:30)' },
  { value: 'UTC', label: 'UTC (+00:00)' },
  { value: 'Europe/Berlin', label: 'Europe/Berlin (UTC+01:00)' },
  { value: 'Europe/Istanbul', label: 'Europe/Istanbul (UTC+03:00)' },
  { value: 'Asia/Dubai', label: 'Asia/Dubai (UTC+04:00)' },
  { value: 'Europe/London', label: 'Europe/London (UTC+00:00)' },
  { value: 'America/New_York', label: 'America/New_York (UTC-05:00)' },
  { value: 'America/Los_Angeles', label: 'America/Los_Angeles (UTC-08:00)' },
  { value: 'Asia/Singapore', label: 'Asia/Singapore (UTC+08:00)' },
];

function SettingsSection({
  title,
  hint,
  action,
  children,
}: {
  title: React.ReactNode;
  hint?: React.ReactNode;
  action?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <div className="grid gap-3 border-b border-hairline pb-6 last:border-b-0 last:pb-0 lg:grid-cols-[240px_minmax(0,1fr)] lg:gap-8">
      <div className="space-y-1.5">
        <h2 className="text-[13px] font-semibold text-ink">{title}</h2>
        {hint && <p className="text-xs leading-relaxed text-inkMuted">{hint}</p>}
        {action && <div className="pt-1">{action}</div>}
      </div>
      <div className="min-w-0">{children}</div>
    </div>
  );
}

export function SettingsPage({ currentAdmin, onAdminUpdated }: SettingsPageProps) {
  const { lang, t } = useI18n();
  const isFa = lang === 'fa';
  const queryClient = useQueryClient();
  const isSuper = currentAdmin.role === 'super_admin';

  const [activeTab, setActiveTab] = useState<SettingsTab>(isSuper ? 'general' : 'security');
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [copiedId, setCopiedId] = useState('');

  const [panelDomain, setPanelDomain] = useState('');
  const [subDomain, setSubDomain] = useState('');
  const [strictDomainLock, setStrictDomainLock] = useState(false);
  const [nginxBusy, setNginxBusy] = useState(false);
  const [nginxPreview, setNginxPreview] = useState<{
    message: string;
    config: string;
    panelDNS?: string;
    subDNS?: string;
  } | null>(null);
  const [panelPathDraft, setPanelPathDraft] = useState('');
  const [panelPathBusy, setPanelPathBusy] = useState(false);
  const [panelPort, setPanelPort] = useState('2053');
  const [subPort, setSubPort] = useState('2096');
  const [globalDns, setGlobalDns] = useState('1.1.1.1, 8.8.8.8');
  const [panelEnabled, setPanelEnabled] = useState(true);
  const [autoProfile, setAutoProfile] = useState('hybrid_wg_reality');
  const [autoUpdateAgents, setAutoUpdateAgents] = useState(true);
  const [engineStealthAlias, setEngineStealthAlias] = useState('mg-engine');
  const [antiBanPrivate, setAntiBanPrivate] = useState(true);
  const [antiBanTorrent, setAntiBanTorrent] = useState(true);
  const [antiBanPorts, setAntiBanPorts] = useState(true);
  const [remarkModel, setRemarkModel] = useState('-ie');
  const [remarkPreset, setRemarkPreset] = useState('-ie');

  const [subTheme, setSubTheme] = useState<SubTheme>('linear-dark');
  const [subBrandTitle, setSubBrandTitle] = useState('MixGate');
  const [subSupportUrl, setSubSupportUrl] = useState('');
  const [subAnnouncement, setSubAnnouncement] = useState('');
  const [subCustomMode, setSubCustomMode] = useState(false);
  const [customHtmlDraft, setCustomHtmlDraft] = useState('');
  const [hasCustomSaved, setHasCustomSaved] = useState(false);
  const [subTemplateBusy, setSubTemplateBusy] = useState(false);
  const [subPreviewOpen, setSubPreviewOpen] = useState(false);
  const [subPreviewTheme, setSubPreviewTheme] = useState<string>('linear-dark');
  const [subPreviewLang, setSubPreviewLang] = useState<'en' | 'fa'>('en');
  const [subPreviewViewport, setSubPreviewViewport] = useState<'desktop' | 'mobile'>('desktop');
  const [subPreviewSrcDoc, setSubPreviewSrcDoc] = useState<string | null>(null);
  const [subPreviewNonce, setSubPreviewNonce] = useState(0);
  const [dragActive, setDragActive] = useState(false);
  const subTemplateFileRef = useRef<HTMLInputElement | null>(null);

  const [sslMode, setSslMode] = useState<SSLMode>('none');
  const [certPath, setCertPath] = useState('');
  const [keyPath, setKeyPath] = useState('');
  const [subCertPath, setSubCertPath] = useState('');
  const [subKeyPath, setSubKeyPath] = useState('');
  const [acmeEmail, setAcmeEmail] = useState('');
  const [uploadTarget, setUploadTarget] = useState<'panel' | 'sub'>('panel');
  const [uploadCertPem, setUploadCertPem] = useState('');
  const [uploadKeyPem, setUploadKeyPem] = useState('');

  const [keyModalOpen, setKeyModalOpen] = useState(false);
  const [newKeyName, setNewKeyName] = useState('');
  const [newKeyAdminId, setNewKeyAdminId] = useState('');
  const [newKeyRpm, setNewKeyRpm] = useState('120');
  const [newKeyScopes, setNewKeyScopes] = useState<string[]>(['info:read', 'clients:read', 'clients:write']);
  const [newKeyExpiry, setNewKeyExpiry] = useState('');
  const [revealedApiKey, setRevealedApiKey] = useState('');

  const [whModalOpen, setWhModalOpen] = useState(false);
  const [whName, setWhName] = useState('');
  const [whUrl, setWhUrl] = useState('');
  const [whSecret, setWhSecret] = useState('');
  const [whEvents, setWhEvents] = useState<string[]>(['client.created', 'client.expired', 'node.offline']);
  const [revealedWhSecret, setRevealedWhSecret] = useState('');

  const [tgForm, setTgForm] = useState<TelegramSettings>({
    tg_enabled: false,
    has_bot_token: false,
    tg_bot_token: '',
    tg_chat_ids: [],
    tg_api_base_url: 'https://api.telegram.org',
    tg_daily_report_enabled: false,
    tg_daily_report_time: '09:00',
    tg_daily_report_timezone: 'UTC',
    tg_backup_enabled: false,
    tg_backup_interval_hours: 24,
    tg_auto_backup_enabled: true,
    tg_backup_time: '01:00',
    tg_backup_timezone: 'Asia/Tehran',
    tg_alerts_node_status: true,
    tg_alerts_tunnel_status: true,
    tg_alerts_security_ban: true,
    tg_alerts_client_limits: true,
  });

  const [backupPassphraseDraft, setBackupPassphraseDraft] = useState('');
  const [restoreFile, setRestoreFile] = useState<File | null>(null);
  const [restorePassphrase, setRestorePassphrase] = useState('');
  const [restoreConfirmOpen, setRestoreConfirmOpen] = useState(false);
  const [backupBusy, setBackupBusy] = useState(false);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [totpSecret, setTotpSecret] = useState('');
  const [totpQrDataUrl, setTotpQrDataUrl] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [auditSearch, setAuditSearch] = useState('');

  const settingsQuery = useQuery({
    queryKey: ['settings'],
    queryFn: api.getSettings,
  });

  const sslQuery = useQuery({
    queryKey: ['settings-ssl'],
    queryFn: api.getSSLSettings,
    enabled: isSuper && (activeTab === 'ssl' || activeTab === 'general'),
  });

  const apiKeysQuery = useQuery({
    queryKey: ['api-keys'],
    queryFn: api.listAPIKeys,
    enabled: isSuper && activeTab === 'api',
  });

  const webhooksQuery = useQuery({
    queryKey: ['webhooks'],
    queryFn: api.listWebhooks,
    enabled: isSuper && activeTab === 'api',
  });

  const adminsQuery = useQuery({
    queryKey: ['admins'],
    queryFn: api.listAdmins,
    enabled: isSuper && activeTab === 'api',
  });

  const tgQuery = useQuery({
    queryKey: ['settings-telegram'],
    queryFn: api.getTelegramSettings,
    enabled: isSuper && activeTab === 'telegram',
  });

  const backupInfoQuery = useQuery({
    queryKey: ['settings-backup'],
    queryFn: api.getBackupInfo,
    enabled: isSuper && activeTab === 'backup',
  });

  const previewClientsQuery = useQuery({
    queryKey: ['clients-preview-sample'],
    queryFn: () => api.listClients(),
    enabled: isSuper && activeTab === 'sub',
  });

  const subTemplateQuery = useQuery({
    queryKey: ['settings-sub-template'],
    queryFn: api.getSubTemplate,
    enabled: isSuper && activeTab === 'sub',
  });

  const auditQuery = useQuery({
    queryKey: ['audit-logs', auditSearch],
    queryFn: () => api.listAuditLogs(60, 0, auditSearch),
    enabled: isSuper && activeTab === 'security',
  });

  useEffect(() => {
    const s = settingsQuery.data?.settings;
    if (!s) return;
    setPanelDomain(s.panel_domain);
    setSubDomain(s.sub_domain);
    setStrictDomainLock(Boolean(s.strict_domain_lock));
    setPanelPathDraft((s.panel_path || currentAdmin.custom_path || '').replace(/^\/+/, ''));
    setPanelPort(String(s.panel_port));
    setSubPort(String(s.sub_port));
    setGlobalDns(s.global_dns);
    setPanelEnabled(s.panel_enabled);
    const rawTheme = (s.sub_theme || '').toLowerCase();
    const themeMap: Record<string, SubTheme> = {
      'linear-dark': 'linear-dark',
      'swiss-light': 'swiss-light',
      'ios-card': 'ios-card',
      'slate-emerald': 'slate-emerald',
      'terminal-mono': 'terminal-mono',
      'obsidian-warm': 'obsidian-warm',
      'liquid-glass': 'linear-dark',
      'minimal-pearl': 'swiss-light',
      'sunset-wave': 'ios-card',
      'aurora-neon': 'slate-emerald',
      'cyber-grid': 'terminal-mono',
      'obsidian-gold': 'obsidian-warm',
      emerald_glass: 'linear-dark',
      'emerald-glass': 'linear-dark',
      minimal_light: 'swiss-light',
      'minimal-light': 'swiss-light',
      carbon_dark: 'obsidian-warm',
      'carbon-dark': 'obsidian-warm',
    };
    const normalizedTheme: SubTheme = themeMap[rawTheme] ?? 'linear-dark';
    setSubTheme(normalizedTheme);
    setSubBrandTitle(s.sub_brand_title || 'MixGate');
    setSubSupportUrl(s.sub_support_url || '');
    setSubAnnouncement(s.sub_announcement || '');
    setSubCustomMode(Boolean(s.sub_custom_template_enabled));
    setHasCustomSaved(Boolean(s.has_custom_sub_template));
    setAutoProfile(s.autoconfig_default_profile || 'hybrid_wg_reality');
    setAutoUpdateAgents(s.auto_update_agents ?? true);
    setEngineStealthAlias(s.engine_stealth_alias || 'mg-engine');
    setAntiBanPrivate(s.antiban_block_private ?? true);
    setAntiBanTorrent(s.antiban_block_bittorrent ?? true);
    setAntiBanPorts(s.antiban_block_abuse_ports ?? true);
    setRemarkModel(s.remark_model || '-ie');
    setRemarkPreset(s.remark_preset || s.remark_model || '-ie');
  }, [settingsQuery.data]);

  useEffect(() => {
    const tpl = subTemplateQuery.data;
    if (!tpl) return;
    setCustomHtmlDraft(tpl.html || '');
    setHasCustomSaved(tpl.has_template);
    setSubCustomMode(tpl.enabled);
  }, [subTemplateQuery.data]);

  useEffect(() => {
    const ssl = sslQuery.data?.ssl;
    if (!ssl) return;
    setSslMode(ssl.mode);
    setCertPath(ssl.cert_path);
    setKeyPath(ssl.key_path);
    setSubCertPath(ssl.sub_cert_path);
    setSubKeyPath(ssl.sub_key_path);
    setAcmeEmail(ssl.acme_email);
  }, [sslQuery.data]);

  useEffect(() => {
    const tg = tgQuery.data?.telegram;
    if (!tg) return;
    setTgForm({
      ...tg,
      tg_auto_backup_enabled: tg.tg_auto_backup_enabled ?? true,
      tg_backup_time: tg.tg_backup_time || '01:00',
      tg_backup_timezone: tg.tg_backup_timezone || 'Asia/Tehran',
      tg_bot_token: '',
    });
  }, [tgQuery.data]);

  const handleCopy = async (id: string, val: string) => {
    const ok = await copyToClipboard(val);
    if (ok) {
      setCopiedId(id);
      window.setTimeout(() => setCopiedId(''), 2000);
    }
  };

  const showError = (err: unknown, fallback = 'Operation failed') => {
    setFeedback({
      type: 'err',
      text: err instanceof ApiError ? err.message : fallback,
    });
  };

  const saveSettingsMutation = useMutation({
    mutationFn: api.updateSettings,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      setFeedback({ type: 'ok', text: t.settings.savedOk });
    },
    onError: (err) => showError(err, 'Failed to save settings'),
  });

  const submitCoreSettings = (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    saveSettingsMutation.mutate({
      panel_domain: panelDomain,
      sub_domain: subDomain,
      strict_domain_lock: strictDomainLock,
      panel_port: Number(panelPort),
      sub_port: Number(subPort),
      global_dns: globalDns,
      panel_enabled: panelEnabled,
      sub_theme: subTheme,
      sub_brand_title: subBrandTitle,
      sub_support_url: subSupportUrl,
      sub_announcement: subAnnouncement,
      sub_custom_template_enabled: subCustomMode && hasCustomSaved,
      autoconfig_default_profile: autoProfile,
      auto_update_agents: autoUpdateAgents,
      engine_stealth_alias: engineStealthAlias.trim() || 'mg-engine',
      antiban_block_private: antiBanPrivate,
      antiban_block_bittorrent: antiBanTorrent,
      antiban_block_abuse_ports: antiBanPorts,
      remark_model: remarkModel,
      remark_preset: remarkPreset,
    });
  };

  const handleApplyNginx = async (dryRun: boolean) => {
    setFeedback(null);
    setNginxBusy(true);
    try {
      const resp = await api.applyNginxSettings({
        panel_domain: panelDomain.trim(),
        sub_domain: subDomain.trim(),
        strict_domain_lock: strictDomainLock,
        dry_run: dryRun,
      });
      const r = resp.result;
      setNginxPreview({
        message: r.message,
        config: r.config_preview,
        panelDNS: r.panel_dns
          ? `${r.panel_dns.domain}: ${r.panel_dns.error || (r.panel_dns.resolved_ips || []).join(', ') || 'none'}`
          : undefined,
        subDNS: r.sub_dns
          ? `${r.sub_dns.domain}: ${r.sub_dns.error || (r.sub_dns.resolved_ips || []).join(', ') || 'none'}`
          : undefined,
      });
      setFeedback({ type: 'ok', text: r.message });
      if (!dryRun) {
        queryClient.invalidateQueries({ queryKey: ['settings'] });
      }
    } catch (err) {
      setFeedback({ type: 'err', text: (err as Error).message });
    } finally {
      setNginxBusy(false);
    }
  };

  const generateRandomPanelPath = () => {
    const chars = 'abcdefghijklmnopqrstuvwxyz0123456789';
    let out = 'mg-';
    for (let i = 0; i < 8; i++) {
      out += chars[Math.floor(Math.random() * chars.length)];
    }
    setPanelPathDraft(out);
  };

  const handleSavePanelPath = async () => {
    const clean = panelPathDraft.trim().replace(/^\/+|\/+$/g, '');
    if (!clean) return;
    const confirmMsg =
      lang === 'fa'
        ? `آدرس مخفی پنل به /${clean} تغییر می‌کند و صفحه به آدرس جدید هدایت می‌شود. ادامه می‌دهید؟`
        : `Change the secret panel path to /${clean} and redirect immediately?`;
    if (!window.confirm(confirmMsg)) {
      return;
    }
    setFeedback(null);
    setPanelPathBusy(true);
    try {
      const resp = await api.updatePanelPath(clean);
      const nextPath = resp.panel_path;
      setFeedback({
        type: 'ok',
        text: lang === 'fa' ? `مسیر پنل به ${nextPath} تغییر یافت. در حال انتقال...` : `Panel path updated to ${nextPath}. Redirecting...`,
      });
      window.setTimeout(() => {
        window.location.href = `${nextPath}/settings`;
      }, 450);
    } catch (err) {
      setFeedback({ type: 'err', text: (err as Error).message });
    } finally {
      setPanelPathBusy(false);
    }
  };

  const handleSubTemplateFile = async (file: File | null) => {
    if (!file) return;
    setFeedback(null);
    setSubTemplateBusy(true);
    try {
      const text = await file.text();
      setCustomHtmlDraft(text);
      await api.uploadSubTemplateFile(file, true);
      setHasCustomSaved(true);
      setSubCustomMode(true);
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      queryClient.invalidateQueries({ queryKey: ['settings-sub-template'] });
      setFeedback({
        type: 'ok',
        text: isFa ? 'قالب HTML سفارشی با موفقیت ذخیره و فعال شد.' : 'Custom HTML template validated, saved, and enabled.',
      });
    } catch (err) {
      showError(err, 'Failed to upload custom template');
    } finally {
      setSubTemplateBusy(false);
    }
  };

  const handleSaveCustomHtml = async () => {
    if (!customHtmlDraft.trim()) return;
    setFeedback(null);
    setSubTemplateBusy(true);
    try {
      await api.saveSubTemplateHTML(customHtmlDraft, true);
      setHasCustomSaved(true);
      setSubCustomMode(true);
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      queryClient.invalidateQueries({ queryKey: ['settings-sub-template'] });
      setFeedback({
        type: 'ok',
        text: isFa ? 'قالب HTML سفارشی با موفقیت ذخیره و فعال شد.' : 'Custom HTML template validated, saved, and enabled.',
      });
    } catch (err) {
      showError(err, 'Invalid Go HTML template syntax');
    } finally {
      setSubTemplateBusy(false);
    }
  };

  const handleResetSubTemplate = async () => {
    setFeedback(null);
    setSubTemplateBusy(true);
    try {
      await api.deleteSubTemplate();
      setCustomHtmlDraft('');
      setHasCustomSaved(false);
      setSubCustomMode(false);
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      queryClient.invalidateQueries({ queryKey: ['settings-sub-template'] });
      setFeedback({
        type: 'ok',
        text: isFa ? 'قالب سفارشی حذف شد و به پوسته پیش‌فرض بازگشت.' : 'Custom template cleared. Reverted to built-in theme.',
      });
    } catch (err) {
      showError(err, 'Failed to reset custom template');
    } finally {
      setSubTemplateBusy(false);
    }
  };

  const handleDownloadStarterHtml = async () => {
    setFeedback(null);
    try {
      const { blob, filename } = await api.downloadStarterSubTemplate();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      showError(err, 'Failed to download starter HTML');
    }
  };

  const openSubPreview = async (modeOrTheme: string, useDraft = false) => {
    setFeedback(null);
    const preferredLang: 'en' | 'fa' = isFa ? 'fa' : 'en';
    setSubPreviewLang(preferredLang);
    setSubPreviewTheme(modeOrTheme);
    setSubPreviewSrcDoc(null);
    if (useDraft && customHtmlDraft.trim()) {
      try {
        const rendered = await api.renderDraftSubTemplatePreview(customHtmlDraft, preferredLang);
        setSubPreviewSrcDoc(rendered);
      } catch (err) {
        showError(err, 'Failed to render custom HTML preview');
        return;
      }
    }
    setSubPreviewNonce((n) => n + 1);
    setSubPreviewOpen(true);
  };

  const SUB_THEMES: {
    id: SubTheme;
    nameEn: string;
    nameFa: string;
    descEn: string;
    descFa: string;
    swatch: string;
    dot: string;
    badge: string;
  }[] = [
    {
      id: 'linear-dark',
      nameEn: 'Linear Dark',
      nameFa: 'لینیر تیره (Linear Dark)',
      descEn: 'Carbon #09090B utility card with SVG ring gauge & segmented tabs',
      descFa: 'کارت کربنی تیره با حلقه مصرف SVG و تب‌های یکپارچه',
      swatch: 'bg-[#09090B] text-[#F4F4F5] border-[#242429]',
      dot: 'bg-[#10B981]',
      badge: 'Default',
    },
    {
      id: 'swiss-light',
      nameEn: 'Swiss Light',
      nameFa: 'سوئیس روشن (Swiss Light)',
      descEn: 'Crisp pure white daylight layout with razor-sharp hairlines',
      descFa: 'پوسته سفید روزانه با تایپوگرافی دقیق و خطوط ظریف',
      swatch: 'bg-[#FFFFFF] text-[#09090B] border-[#E4E4E7]',
      dot: 'bg-[#09090B]',
      badge: 'Light',
    },
    {
      id: 'ios-card',
      nameEn: 'iOS Card',
      nameFa: 'کارت iOS (iOS Card)',
      descEn: 'Adaptive light/dark native iOS grouped-list sheet layout',
      descFa: 'چیدمان لیستی بومی iOS با تطبیق خودکار حالت روشن و تیره',
      swatch: 'bg-[#F2F2F7] text-[#1C1C1E] border-[#D1D1D6]',
      dot: 'bg-[#007AFF]',
      badge: 'Adaptive',
    },
    {
      id: 'slate-emerald',
      nameEn: 'Slate Emerald',
      nameFa: 'اسلیت زمردی (Slate Emerald)',
      descEn: 'Deep neutral slate #0F1115 with emerald status & mono pills',
      descFa: 'خاکستری تیره خنثی با نشانگر زمردی و تگ‌های مونواسپیس',
      swatch: 'bg-[#0F1115] text-[#F1F5F9] border-[#222630]',
      dot: 'bg-[#10B981]',
      badge: 'Emerald',
    },
    {
      id: 'terminal-mono',
      nameEn: 'Terminal Mono',
      nameFa: 'ترمینال مونو (Terminal Mono)',
      descEn: 'Developer-grade monospace status sheet inspired by Vercel CLI',
      descFa: 'برگه وضعیت مونواسپیس مهندسی با تراز دقیق و سرعت بالا',
      swatch: 'bg-[#0A0A0A] text-[#EDEDED] border-[#262626] font-mono',
      dot: 'bg-[#EDEDED]',
      badge: 'Mono',
    },
    {
      id: 'obsidian-warm',
      nameEn: 'Obsidian Warm',
      nameFa: 'ابسیدین گرم (Obsidian Warm)',
      descEn: 'Warm charcoal #121110 with understated sand/amber accents',
      descFa: 'ذغالی گرم با تاکیدهای کهربایی ملایم و فاصله‌گذاری ظریف',
      swatch: 'bg-[#121110] text-[#F5F2EB] border-[#292623]',
      dot: 'bg-[#D6A85A]',
      badge: 'Warm',
    },
  ];

  const TEMPLATE_VARS = [
    '{{.Username}}',
    '{{.Status}}',
    '{{.TrafficUsed}}',
    '{{.TrafficLimit}}',
    '{{.TrafficRemaining}}',
    '{{.TrafficPercent}}',
    '{{.UploadBytes}}',
    '{{.DownloadBytes}}',
    '{{.ExpiryDate}}',
    '{{.DaysLeft}}',
    '{{.SubURL}}',
    '{{.PanelTitle}}',
    '{{.Lang}}',
    '{{.Dir}}',
    '{{.Configs}}',
    '{{.ConfigsJSON}}',
  ];

  const saveSslMutation = useMutation({
    mutationFn: api.updateSSLSettings,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['settings-ssl'] });
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      setFeedback({ type: 'ok', text: t.settings.savedOk });
    },
    onError: (err) => showError(err, 'Failed to update SSL settings'),
  });

  const issueSslMutation = useMutation({
    mutationFn: () =>
      api.issueACMESSL({
        panel_domain: panelDomain.trim(),
        sub_domain: subDomain.trim(),
        acme_email: acmeEmail.trim(),
        strict_domain_lock: strictDomainLock,
      }),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['settings-ssl'] });
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      const extra = res.installed_nginx ? ' (Nginx auto-installed)' : '';
      setFeedback({
        type: 'ok',
        text: (res.message || "Let's Encrypt SSL certificates issued successfully") + extra,
      });
    },
    onError: (err) => showError(err, 'Failed to issue SSL certificate'),
  });

  const uploadSslMutation = useMutation({
    mutationFn: api.uploadSSLCert,
    onSuccess: () => {
      setUploadCertPem('');
      setUploadKeyPem('');
      queryClient.invalidateQueries({ queryKey: ['settings-ssl'] });
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      setFeedback({ type: 'ok', text: t.settings.savedOk });
    },
    onError: (err) => showError(err, 'Failed to upload PEM certificate'),
  });

  const createKeyMutation = useMutation({
    mutationFn: api.createAPIKey,
    onSuccess: (res) => {
      setRevealedApiKey(res.raw_key);
      setKeyModalOpen(false);
      queryClient.invalidateQueries({ queryKey: ['api-keys'] });
    },
    onError: (err) => showError(err, 'Failed to create API key'),
  });

  const toggleKeyMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: number; enabled: boolean }) =>
      api.updateAPIKey(id, { enabled }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['api-keys'] }),
    onError: (err) => showError(err),
  });

  const deleteKeyMutation = useMutation({
    mutationFn: api.deleteAPIKey,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['api-keys'] }),
    onError: (err) => showError(err),
  });

  const createWebhookMutation = useMutation({
    mutationFn: api.createWebhook,
    onSuccess: (res) => {
      setRevealedWhSecret(res.raw_secret);
      setWhModalOpen(false);
      queryClient.invalidateQueries({ queryKey: ['webhooks'] });
    },
    onError: (err) => showError(err, 'Failed to create webhook'),
  });

  const toggleWebhookMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: number; enabled: boolean }) =>
      api.updateWebhook(id, { enabled }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['webhooks'] }),
    onError: (err) => showError(err),
  });

  const deleteWebhookMutation = useMutation({
    mutationFn: api.deleteWebhook,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['webhooks'] }),
    onError: (err) => showError(err),
  });

  const testWebhookMutation = useMutation({
    mutationFn: api.testWebhook,
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['webhooks'] });
      setFeedback({ type: 'ok', text: `Webhook HTTP ${res.status_code}` });
    },
    onError: (err) => {
      queryClient.invalidateQueries({ queryKey: ['webhooks'] });
      showError(err, 'Webhook test failed');
    },
  });

  const [tgChatDraft, setTgChatDraft] = useState('');

  const commitTgChatDraft = (form: TelegramSettings): TelegramSettings => {
    const parts = tgChatDraft
      .split(/[\s,]+/)
      .map((v) => v.trim())
      .filter((v) => v.length > 0);
    if (parts.length === 0) return form;
    const merged = [...form.tg_chat_ids];
    for (const part of parts) {
      if (!merged.includes(part)) merged.push(part);
    }
    const next = { ...form, tg_chat_ids: merged };
    setTgForm(next);
    setTgChatDraft('');
    return next;
  };

  const saveTgMutation = useMutation({
    mutationFn: api.updateTelegramSettings,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['settings-telegram'] });
      setFeedback({ type: 'ok', text: t.settings.savedOk });
    },
    onError: (err) => showError(err, 'Failed to save Telegram settings'),
  });

  const testTgReportMutation = useMutation({
    mutationFn: api.testTelegramReport,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['settings-telegram'] });
      setFeedback({ type: 'ok', text: t.settings.tgReportSent });
    },
    onError: (err) => {
      queryClient.invalidateQueries({ queryKey: ['settings-telegram'] });
      showError(err, 'Failed to send Telegram report');
    },
  });

  const sendTgBackupMutation = useMutation({
    mutationFn: api.sendTelegramBackup,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['settings-telegram'] });
      setFeedback({ type: 'ok', text: t.settings.tgBackupSent });
    },
    onError: (err) => {
      queryClient.invalidateQueries({ queryKey: ['settings-telegram'] });
      showError(err, 'Failed to upload Telegram backup');
    },
  });

  const savePassphraseMutation = useMutation({
    mutationFn: api.updateBackupPassphrase,
    onSuccess: () => {
      setBackupPassphraseDraft('');
      queryClient.invalidateQueries({ queryKey: ['settings-backup'] });
      setFeedback({ type: 'ok', text: t.settings.savedOk });
    },
    onError: (err) => showError(err, 'Failed to save backup passphrase'),
  });

  const handleDownloadBackup = async () => {
    setFeedback(null);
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
      showError(err, 'Failed to download backup');
    } finally {
      setBackupBusy(false);
    }
  };

  const handleConfirmRestore = async () => {
    if (!restoreFile) return;
    setFeedback(null);
    setBackupBusy(true);
    try {
      await api.restoreBackupFile(restoreFile, restorePassphrase.trim() || undefined);
      setRestoreConfirmOpen(false);
      setRestoreFile(null);
      setRestorePassphrase('');
      queryClient.invalidateQueries();
      setFeedback({ type: 'ok', text: t.settings.restoreSuccess });
    } catch (err) {
      setRestoreConfirmOpen(false);
      showError(err, 'Failed to restore backup');
    } finally {
      setBackupBusy(false);
    }
  };

  const changePwdMutation = useMutation({
    mutationFn: api.changeOwnPassword,
    onSuccess: () => {
      setCurrentPassword('');
      setNewPassword('');
      setFeedback({ type: 'ok', text: t.admins.updatePassword });
    },
    onError: (err) => showError(err, 'Failed to update password'),
  });

  const startTotpSetup = async () => {
    setFeedback(null);
    try {
      const res = await api.setupTOTP();
      setTotpSecret(res.secret);
      const dataUrl = await QRCode.toDataURL(res.otpauth_uri, { width: 200, margin: 1 });
      setTotpQrDataUrl(dataUrl);
    } catch (err) {
      showError(err, 'Failed to initialize 2FA setup');
    }
  };

  const enableTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    try {
      await api.enableTOTP(totpCode.trim());
      setTotpSecret('');
      setTotpQrDataUrl('');
      setTotpCode('');
      onAdminUpdated();
      setFeedback({ type: 'ok', text: t.settings.activate2FA });
    } catch (err) {
      showError(err, 'Invalid 2FA code');
    }
  };

  const disableTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    try {
      await api.disableTOTP(totpCode.trim());
      setTotpCode('');
      onAdminUpdated();
      setFeedback({ type: 'ok', text: t.settings.disable2FA });
    } catch (err) {
      showError(err, 'Invalid 2FA code');
    }
  };

  const settings = settingsQuery.data?.settings;
  const publicIp = settingsQuery.data?.public_ip || '127.0.0.1';
  const liveResolvedHost =
    subDomain.trim() || panelDomain.trim() || publicIp;
  const liveSourceLabel = subDomain.trim()
    ? t.settings.activeSourceSub
    : panelDomain.trim()
      ? t.settings.activeSourcePanel
      : t.settings.activeSourceIP;

  const firstSampleClient = previewClientsQuery.data?.clients?.[0];
  const previewSubUrl = settings
    ? firstSampleClient
      ? `${settings.effective_sub_url}/sub/${firstSampleClient.sub_token}?format=html`
      : settings.effective_sub_url
    : '';

  const tabs: { id: SettingsTab; label: string; icon: React.ReactNode; superOnly?: boolean }[] = [
    { id: 'general', label: t.settings.tabGeneral, icon: <Globe className="h-3.5 w-3.5" />, superOnly: true },
    { id: 'sub', label: t.settings.tabSub, icon: <Link2 className="h-3.5 w-3.5" />, superOnly: true },
    { id: 'ssl', label: t.settings.tabSSL, icon: <Lock className="h-3.5 w-3.5" />, superOnly: true },
    { id: 'api', label: t.settings.tabAPI, icon: <Webhook className="h-3.5 w-3.5" />, superOnly: true },
    { id: 'telegram', label: t.settings.tabTelegram, icon: <Bot className="h-3.5 w-3.5" />, superOnly: true },
    { id: 'backup', label: t.settings.tabBackup, icon: <DatabaseBackup className="h-3.5 w-3.5" />, superOnly: true },
    { id: 'security', label: t.settings.tabSecurity, icon: <ShieldCheck className="h-3.5 w-3.5" /> },
  ];

  const availableScopes = apiKeysQuery.data?.available_scopes ?? [
    'info:read',
    'clients:read',
    'clients:write',
    'inbounds:read',
    'nodes:read',
    'tunnels:read',
    'admins:write',
  ];

  const availableEvents = webhooksQuery.data?.available_events ?? [
    'client.created',
    'client.expired',
    'client.quota_reached',
    'node.offline',
    'node.online',
    'tunnel.down',
    'tunnel.up',
    'security.ban',
  ];

  const distinctSubDomain =
    subDomain.trim() !== '' && subDomain.trim().toLowerCase() !== panelDomain.trim().toLowerCase();

  const liveCerts = sslQuery.data?.certificates ?? [];
  const primaryCert = liveCerts.find((c) => !c.error && c.active !== false) ?? liveCerts[0];

  const renderLiveSslBadge = () => {
    if (primaryCert && !primaryCert.error && primaryCert.active !== false) {
      return (
        <Badge tone={primaryCert.days_left > 14 ? 'emerald' : 'amber'} dot>
          {isFa ? `SSL معتبر · ${primaryCert.days_left} روز` : `Valid · ${primaryCert.days_left}d`}
        </Badge>
      );
    }
    if (primaryCert?.error) {
      return (
        <Badge tone="rose" dot>
          {isFa ? 'خطای SSL' : 'SSL Error'}
        </Badge>
      );
    }
    return (
      <Badge tone="neutral" dot>
        {sslMode === 'none' ? (isFa ? 'بدون SSL' : 'No SSL') : `SSL (${sslMode.toUpperCase()})`}
      </Badge>
    );
  };

  return (
    <div className="space-y-6">
      <Tabs
        value={activeTab}
        onChange={(id) => {
          setFeedback(null);
          setActiveTab(id);
        }}
        tabs={tabs
          .filter((tab) => !tab.superOnly || isSuper)
          .map((tab) => ({ id: tab.id, label: tab.label, icon: tab.icon }))}
      />

      {feedback && (
        <div
          className={
            feedback.type === 'ok'
              ? 'flex items-center gap-2 rounded-lg border border-ok/30 bg-ok/10 px-3.5 py-2 text-xs text-[#15803d] dark:text-[#4ade80]'
              : 'rounded-lg border border-bad/30 bg-bad/10 px-3.5 py-2 text-xs text-bad'
          }
        >
          {feedback.type === 'ok' && <CheckCircle2 className="h-4 w-4 shrink-0" />}
          <span>{feedback.text}</span>
        </div>
      )}

      {activeTab === 'general' && isSuper && (
        <form onSubmit={submitCoreSettings} className="space-y-6">
          <SettingsSection
            title={isFa ? 'دامنه، Nginx خودکار و SSL' : 'Domain, Auto-Nginx & SSL'}
            hint={
              isFa
                ? 'بررسی رکورد DNS، پیکربندی Nginx و صدور گواهی SSL با یک کلیک.'
                : 'Verify DNS records, configure Nginx reverse proxy, and issue TLS.'
            }
          >
            <Card className="p-4 sm:p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline pb-3">
                <span className="text-xs font-semibold text-ink">
                  {isFa ? 'دامنه‌ها و گواهی زنده' : 'Domains & Live Certificate'}
                </span>
                {renderLiveSslBadge()}
              </div>

              <div className="grid gap-3.5 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.panelDomain}
                  </label>
                  <Input
                    dir="ltr"
                    value={panelDomain}
                    onChange={(e) => setPanelDomain(e.target.value)}
                    placeholder="panel.example.com"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.subDomain}
                  </label>
                  <Input
                    dir="ltr"
                    value={subDomain}
                    onChange={(e) => setSubDomain(e.target.value)}
                    placeholder={t.settings.subDomainPlaceholder}
                  />
                </div>
              </div>

              <div className="rounded-lg border border-hairline bg-inset p-3 space-y-2.5">
                <Switch
                  checked={strictDomainLock}
                  onChange={setStrictDomainLock}
                  label={
                    isFa
                      ? 'فعال‌سازی قفل دامنه (مسدود کردن دسترسی مستقیم با IP)'
                      : 'Enable Strict Domain Lock (Block direct IP:port access)'
                  }
                />
                <p className="text-[11px] text-inkMuted">
                  {isFa
                    ? 'ابتدا اتصال DNS دامنه را بررسی کنید؛ بازیابی اضطراری همیشه از طریق دستور mix در دسترس است.'
                    : 'Verify DNS before locking raw IP access; emergency recovery remains available via mix CLI.'}
                </p>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    type="button"
                    size="sm"
                    disabled={
                      issueSslMutation.isPending ||
                      nginxBusy ||
                      (!panelDomain.trim() && !subDomain.trim())
                    }
                    onClick={() => issueSslMutation.mutate()}
                  >
                    <Lock className="h-3.5 w-3.5" />
                    {issueSslMutation.isPending
                      ? isFa
                        ? 'در حال بررسی و صدور...'
                        : 'Setting up Nginx + SSL...'
                      : isFa
                        ? 'بررسی DNS و نصب خودکار Nginx + SSL'
                        : 'Verify DNS & Setup Nginx + SSL'}
                  </Button>
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    disabled={nginxBusy || (!panelDomain.trim() && !subDomain.trim())}
                    onClick={() => handleApplyNginx(true)}
                  >
                    {nginxBusy
                      ? '...'
                      : isFa
                        ? 'پیش‌نمایش Nginx'
                        : 'Preview Nginx'}
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    disabled={nginxBusy || (!panelDomain.trim() && !subDomain.trim())}
                    onClick={() => handleApplyNginx(false)}
                  >
                    {isFa ? 'اعمال فقط Nginx' : 'Apply Nginx Only'}
                  </Button>
                </div>
              </div>

              {nginxPreview && (
                <div className="space-y-2 border-t border-hairline pt-3">
                  <div className="text-[11px] text-inkSecondary">{nginxPreview.message}</div>
                  {nginxPreview.panelDNS && (
                    <div dir="ltr" className="break-all font-mono text-[11px] text-inkMuted">
                      Panel DNS: {nginxPreview.panelDNS}
                    </div>
                  )}
                  {nginxPreview.subDNS && (
                    <div dir="ltr" className="break-all font-mono text-[11px] text-inkMuted">
                      Sub DNS: {nginxPreview.subDNS}
                    </div>
                  )}
                  {nginxPreview.config && (
                    <pre
                      dir="ltr"
                      className="max-h-48 overflow-auto rounded-lg border border-hairline bg-inset p-3 font-mono text-[11px] text-inkSecondary"
                    >
                      {nginxPreview.config}
                    </pre>
                  )}
                </div>
              )}
            </Card>
          </SettingsSection>

          <SettingsSection
            title={isFa ? 'شبکه و پورت‌های پنل' : 'Core Network & Ports'}
            hint={isFa ? 'پورت پنل، DNS سراسری و پروفایل پیش‌فرض.' : 'Panel listener port, global DNS, and default profile.'}
          >
            <Card className="p-4 sm:p-5 space-y-4">
              <div className="space-y-2">
                <Switch
                  checked={panelEnabled}
                  onChange={setPanelEnabled}
                  label={t.settings.panelEnabled}
                />
                {!panelEnabled && (
                  <div className="flex items-start gap-2 rounded-lg border border-warn/30 bg-warn/10 px-3 py-2 text-xs text-[#b45309] dark:text-[#fbbf24]">
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                    <span>{t.settings.panelDisabledWarn}</span>
                  </div>
                )}
              </div>

              <div className="grid gap-3.5 sm:grid-cols-3">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.panelPort}
                  </label>
                  <Input
                    type="number"
                    min={1}
                    max={65535}
                    dir="ltr"
                    className="font-mono"
                    value={panelPort}
                    onChange={(e) => setPanelPort(e.target.value)}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.globalDns}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono"
                    value={globalDns}
                    onChange={(e) => setGlobalDns(e.target.value)}
                    placeholder="1.1.1.1, 8.8.8.8"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.autoConfigDefault}
                  </label>
                  <Select
                    value={autoProfile}
                    onChange={setAutoProfile}
                    options={[
                      { value: 'hybrid_wg_reality', label: t.settings.profileBalanced },
                      { value: 'kernel_wireguard', label: t.settings.profileWG },
                      { value: 'amneziawg', label: t.settings.profileAWG },
                      { value: 'vless_reality', label: t.settings.profileReality },
                    ]}
                  />
                </div>
              </div>
            </Card>
          </SettingsSection>

          <SettingsSection
            title={isFa ? 'مسیر مخفی پنل' : 'Panel Secret Path'}
            hint={isFa ? 'تغییر آنی مسیر ورود پنل بدون قطعی.' : 'Live hot-swap base URL path without restart.'}
          >
            <Card className="p-4 sm:p-5 space-y-3">
              <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                <div className="flex min-w-0 flex-1 items-center gap-1.5" dir="ltr">
                  <span className="font-mono text-xs text-inkMuted">/</span>
                  <Input
                    dir="ltr"
                    className="font-mono"
                    value={panelPathDraft}
                    onChange={(e) => setPanelPathDraft(e.target.value.replace(/^\/+/, ''))}
                    placeholder="my-secret-panel"
                  />
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Button type="button" variant="secondary" size="sm" onClick={generateRandomPanelPath}>
                    {isFa ? 'تصادفی' : 'Random'}
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    disabled={panelPathBusy || !panelPathDraft.trim()}
                    onClick={handleSavePanelPath}
                  >
                    {panelPathBusy ? '...' : isFa ? 'ذخیره مسیر' : 'Update Path'}
                  </Button>
                </div>
              </div>
              <div dir="ltr" className="break-all font-mono text-[11px] text-inkMuted">
                {window.location.origin}/{panelPathDraft.trim().replace(/^\/+|\/+$/g, '') || 'mg-panel'}
              </div>
            </Card>
          </SettingsSection>

          <SettingsSection
            title={t.settings.antiBanTitle}
            hint={isFa ? 'محافظت خودکار نودها در برابر مسدودسازی دیتاسنتر.' : 'Node agent updates and outbound abuse protection.'}
          >
            <Card className="p-4 sm:p-5 space-y-4">
              <Switch
                checked={autoUpdateAgents}
                onChange={setAutoUpdateAgents}
                label={t.settings.autoUpdateAgents}
              />

              <div className="max-w-sm border-t border-hairline pt-3.5">
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.settings.engineStealthAlias}
                </label>
                <Input
                  dir="ltr"
                  className="font-mono"
                  value={engineStealthAlias}
                  onChange={(e) => setEngineStealthAlias(e.target.value)}
                  placeholder="mg-engine"
                />
              </div>

              <div className="grid gap-2.5 border-t border-hairline pt-3.5 sm:grid-cols-2">
                <Switch
                  checked={antiBanPrivate}
                  onChange={setAntiBanPrivate}
                  label={t.settings.antiBanPrivate}
                />
                <Switch
                  checked={antiBanTorrent}
                  onChange={setAntiBanTorrent}
                  label={t.settings.antiBanTorrent}
                />
                <Switch
                  checked={antiBanPorts}
                  onChange={setAntiBanPorts}
                  label={t.settings.antiBanAbusePorts}
                />
              </div>

              <div className="flex justify-end border-t border-hairline pt-3.5">
                <Button type="submit" disabled={saveSettingsMutation.isPending}>
                  {t.settings.saveSettings}
                </Button>
              </div>
            </Card>
          </SettingsSection>
        </form>
      )}

      {activeTab === 'sub' && isSuper && (
        <form onSubmit={submitCoreSettings} className="space-y-6">
          <SettingsSection
            title={t.settings.resolvedEndpoint}
            hint={isFa ? 'هاست، پورت و برندینگ سرویس اشتراک.' : 'Subscription host, port, and portal branding.'}
          >
            <Card className="p-4 sm:p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-hairline bg-inset px-3 py-2.5 text-xs">
                <div dir="ltr" className="flex flex-wrap items-center gap-3 font-mono">
                  <span className="text-ink">Host: {liveResolvedHost}</span>
                  {settings && (
                    <span className="text-inkSecondary">
                      {settings.effective_sub_url}/sub/:token
                    </span>
                  )}
                </div>
                <Badge tone="emerald" dot>
                  {liveSourceLabel}
                </Badge>
              </div>

              <div className="grid gap-3.5 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.subDomain}
                  </label>
                  <Input
                    dir="ltr"
                    value={subDomain}
                    onChange={(e) => setSubDomain(e.target.value)}
                    placeholder={t.settings.subDomainPlaceholder}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.subPort}
                  </label>
                  <Input
                    type="number"
                    min={1}
                    max={65535}
                    dir="ltr"
                    className="font-mono"
                    value={subPort}
                    onChange={(e) => setSubPort(e.target.value)}
                  />
                </div>
              </div>

              <div className="grid gap-3.5 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.brandTitle}
                  </label>
                  <Input
                    value={subBrandTitle}
                    onChange={(e) => setSubBrandTitle(e.target.value)}
                    placeholder="MixGate VPN"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.supportUrl}
                  </label>
                  <Input
                    dir="ltr"
                    value={subSupportUrl}
                    onChange={(e) => setSubSupportUrl(e.target.value)}
                    placeholder="https://t.me/support"
                  />
                </div>
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.settings.announcement}
                </label>
                <Input
                  value={subAnnouncement}
                  onChange={(e) => setSubAnnouncement(e.target.value)}
                  placeholder=""
                />
              </div>
            </Card>
          </SettingsSection>

          <SettingsSection
            title={isFa ? 'الگوی نام کانفیگ (سبک 3x-ui / سنایی)' : 'Config Name / Remark Model (3x-ui Style)'}
            hint={
              isFa
                ? 'نحوه نمایش نام کانفیگ‌ها در لینک اشتراک، QR کد و کلاینت‌های VPN (با پشتیبانی کامل ایموجی).'
                : 'Control how config names appear in subscription links, QR codes, and VPN apps (full UTF-8 & emoji support).'
            }
          >
            <Card className="p-4 sm:p-5 space-y-4">
              {(() => {
                const knownPresets = ['i', '-ie', '-ei', '-io', '-iet'];
                const effectivePreset = knownPresets.includes(remarkPreset) ? remarkPreset : 'custom';
                const currentSep = /^[^ieotd]/i.test(remarkModel) ? remarkModel[0] : '-';
                const currentTokens = remarkModel.replace(/^[^ieotd]/i, '').toLowerCase();
                const joiner = currentSep === ' ' ? ' ' : ` ${currentSep} `;
                const sampleMap: Record<string, string> = {
                  i: '🇩🇪 Germany Reality',
                  e: 'ali',
                  o: 'CDN',
                  t: '4.2GB',
                  d: '12d',
                };
                const previewText = currentTokens
                  .split('')
                  .map((ch) => sampleMap[ch])
                  .filter(Boolean)
                  .join(joiner) || '🇩🇪 Germany Reality - ali';
                const toggleToken = (tok: string) => {
                  const nextTokens = currentTokens.includes(tok)
                    ? currentTokens.replace(tok, '')
                    : currentTokens + tok;
                  const finalTokens = nextTokens || 'i';
                  setRemarkPreset('custom');
                  setRemarkModel(finalTokens.length === 1 ? finalTokens : `${currentSep}${finalTokens}`);
                };
                const setSep = (sep: string) => {
                  const toks = currentTokens || 'ie';
                  setRemarkPreset('custom');
                  setRemarkModel(`${sep}${toks}`);
                };
                return (
                  <>
                    <div className="grid gap-3 sm:grid-cols-2">
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">
                          {isFa ? 'قالب آماده' : 'Remark Preset'}
                        </label>
                        <Select
                          value={effectivePreset}
                          onChange={(val) => {
                            setRemarkPreset(val);
                            if (val !== 'custom') {
                              setRemarkModel(val);
                            }
                          }}
                          options={[
                            { value: 'i', label: isFa ? 'فقط نام اینباند (🇩🇪 Germany Reality)' : 'Inbound Name Only (🇩🇪 Germany Reality)' },
                            { value: '-ie', label: isFa ? 'اینباند + کاربر (🇩🇪 Germany Reality - ali)' : 'Inbound + Client (🇩🇪 Germany Reality - ali)' },
                            { value: '-ei', label: isFa ? 'کاربر + اینباند (ali - 🇩🇪 Germany Reality)' : 'Client + Inbound (ali - 🇩🇪 Germany Reality)' },
                            { value: '-io', label: isFa ? 'اینباند + هاست (🇩🇪 Germany Reality - CDN)' : 'Inbound + Host (🇩🇪 Germany Reality - CDN)' },
                            { value: '-iet', label: isFa ? 'اینباند + کاربر + حجم باقی‌مانده' : 'Inbound + Client + Remaining Traffic' },
                            { value: 'custom', label: isFa ? 'قالب سفارشی' : 'Custom Template' },
                          ]}
                        />
                      </div>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">
                          {isFa ? 'کد الگو' : 'Template Code'}
                        </label>
                        <Input
                          dir="ltr"
                          className="font-mono"
                          value={remarkModel}
                          onChange={(e) => {
                            setRemarkModel(e.target.value);
                            setRemarkPreset('custom');
                          }}
                          placeholder="-ie"
                        />
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-4">
                      <div>
                        <div className="mb-1 text-[11px] font-medium text-inkMuted">
                          {isFa ? 'جداکننده' : 'Separator'}
                        </div>
                        <div className="flex items-center gap-1.5">
                          {[
                            { v: '-', l: '-' },
                            { v: '|', l: '|' },
                            { v: '·', l: '·' },
                            { v: ' ', l: isFa ? 'فاصله' : 'Space' },
                          ].map((s) => (
                            <button
                              key={s.v}
                              type="button"
                              onClick={() => setSep(s.v)}
                              className={cn(
                                'rounded-md border px-2.5 py-1 font-mono text-xs transition-colors',
                                currentSep === s.v
                                  ? 'border-accent bg-accent/10 text-ink font-semibold'
                                  : 'border-hairline bg-subtle text-inkSecondary hover:text-ink',
                              )}
                            >
                              {s.l}
                            </button>
                          ))}
                        </div>
                      </div>

                      <div>
                        <div className="mb-1 text-[11px] font-medium text-inkMuted">
                          {isFa ? 'فیلدها (کلیک برای فعال/غیرفعال)' : 'Tokens (click to toggle)'}
                        </div>
                        <div className="flex flex-wrap items-center gap-1.5">
                          {[
                            { k: 'i', l: isFa ? 'i اینباند' : 'i Inbound' },
                            { k: 'e', l: isFa ? 'e کاربر' : 'e Client' },
                            { k: 'o', l: isFa ? 'o هاست' : 'o Host' },
                            { k: 't', l: isFa ? 't حجم' : 't Traffic' },
                            { k: 'd', l: isFa ? 'd روز' : 'd Days' },
                          ].map((tok) => (
                            <button
                              key={tok.k}
                              type="button"
                              onClick={() => toggleToken(tok.k)}
                              className={cn(
                                'rounded-md border px-2.5 py-1 text-xs transition-colors',
                                currentTokens.includes(tok.k)
                                  ? 'border-accent bg-accent/10 text-ink font-semibold'
                                  : 'border-hairline bg-subtle text-inkSecondary hover:text-ink',
                              )}
                            >
                              {tok.l}
                            </button>
                          ))}
                        </div>
                      </div>
                    </div>

                    <div className="rounded-lg border border-hairline bg-inset px-3.5 py-2.5">
                      <div className="text-[11px] font-medium text-inkMuted">
                        {isFa ? 'پیش‌نمایش زنده نام کانفیگ' : 'Live Config Name Preview'}
                      </div>
                      <div className="mt-1 text-sm font-semibold text-ink">{previewText}</div>
                    </div>
                  </>
                );
              })()}
            </Card>
          </SettingsSection>

          <SettingsSection
            title={isFa ? 'پوسته صفحه اشتراک' : 'Subscription Theme'}
            hint={
              isFa
                ? '۶ پوسته مدرن موبایل-محور یا قالب HTML سفارشی.'
                : '6 precision mobile-first themes or a custom Go HTML template.'
            }
          >
            <Card className="p-4 sm:p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold text-ink">
                  {isFa ? 'انتخاب پوسته' : 'Built-in Themes'}
                </span>
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  onClick={() => openSubPreview(subCustomMode ? 'custom' : subTheme, subCustomMode)}
                >
                  <Eye className="h-3.5 w-3.5" />
                  {isFa ? 'پیش‌نمایش زنده' : 'Live Preview'}
                </Button>
              </div>

              <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                {SUB_THEMES.map((th) => {
                  const selected = !subCustomMode && subTheme === th.id;
                  return (
                    <button
                      key={th.id}
                      type="button"
                      onClick={() => {
                        setSubCustomMode(false);
                        setSubTheme(th.id);
                      }}
                      className={cn(
                        'group relative flex flex-col justify-between rounded-xl border p-3.5 text-start transition-colors',
                        th.swatch,
                        selected ? 'ring-2 ring-accent' : 'hover:opacity-95',
                      )}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="flex items-center gap-2 text-xs font-semibold">
                          <span className={cn('h-2 w-2 rounded-full', th.dot)} />
                          {isFa ? th.nameFa : th.nameEn}
                        </span>
                        <span className="flex items-center gap-1.5">
                          <span className="rounded border border-current/20 px-1.5 py-0.5 text-[10px] font-medium opacity-75">
                            {th.badge}
                          </span>
                          {selected && <Check className="h-3.5 w-3.5 text-accent" />}
                        </span>
                      </div>
                      <p className="mt-2 text-[11px] leading-relaxed opacity-75">
                        {isFa ? th.descFa : th.descEn}
                      </p>
                      <div className="mt-3 flex items-center justify-between text-[10px] opacity-70">
                        <span dir="ltr" className="font-mono">
                          {th.id}
                        </span>
                        <span
                          role="button"
                          tabIndex={0}
                          onClick={(ev) => {
                            ev.stopPropagation();
                            openSubPreview(th.id, false);
                          }}
                          onKeyDown={(ev) => {
                            if (ev.key === 'Enter' || ev.key === ' ') {
                              ev.stopPropagation();
                              ev.preventDefault();
                              openSubPreview(th.id, false);
                            }
                          }}
                          className="inline-flex items-center gap-1 underline hover:opacity-100"
                        >
                          <Eye className="h-3 w-3" />
                          {isFa ? 'پیش‌نمایش' : 'Preview'}
                        </span>
                      </div>
                    </button>
                  );
                })}

                <button
                  type="button"
                  onClick={() => setSubCustomMode(true)}
                  className={cn(
                    'flex flex-col justify-between rounded-xl border border-dashed p-3.5 text-start transition-colors sm:col-span-2 lg:col-span-3',
                    subCustomMode
                      ? 'border-accent bg-accent/5 ring-1 ring-accent'
                      : 'border-hairline bg-inset hover:border-hairlineHover',
                  )}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="flex items-center gap-2 text-xs font-semibold text-ink">
                      <FileCode2 className="h-4 w-4 text-inkSecondary" />
                      {isFa ? 'حالت قالب HTML سفارشی' : 'Custom HTML Template'}
                    </span>
                    <div className="flex items-center gap-2">
                      {hasCustomSaved && (
                        <Badge tone={subCustomMode ? 'emerald' : 'neutral'}>
                          {subCustomMode ? (isFa ? 'فعال' : 'Active') : isFa ? 'ذخیره شده' : 'Saved'}
                        </Badge>
                      )}
                      {subCustomMode && <Check className="h-4 w-4 text-accent" />}
                    </div>
                  </div>
                  <p className="mt-1 text-[11px] text-inkMuted">
                    {isFa
                      ? 'آپلود یا ویرایش قالب Go html/template اختصاصی (حداکثر ۵۱۲ کیلوبایت).'
                      : 'Upload or edit a Go html/template subscription page (max 512 KB, XSS-safe).'}
                  </p>
                </button>
              </div>

              {subCustomMode && (
                <div className="space-y-3.5 rounded-xl border border-hairline bg-inset p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 text-xs font-semibold text-ink">
                      <Code2 className="h-4 w-4 text-inkSecondary" />
                      {isFa ? 'ویرایشگر قالب HTML سفارشی' : 'Custom HTML Template Editor'}
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Button type="button" size="sm" variant="secondary" onClick={handleDownloadStarterHtml}>
                        <Download className="h-3.5 w-3.5" />
                        {isFa ? 'دانلود فایل نمونه' : 'Starter HTML'}
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant="secondary"
                        disabled={!customHtmlDraft.trim() && !hasCustomSaved}
                        onClick={() => openSubPreview('custom', Boolean(customHtmlDraft.trim()))}
                      >
                        <Eye className="h-3.5 w-3.5" />
                        {isFa ? 'پیش‌نمایش' : 'Preview'}
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant="danger"
                        disabled={subTemplateBusy}
                        onClick={handleResetSubTemplate}
                      >
                        <RotateCcw className="h-3.5 w-3.5" />
                        {isFa ? 'بازنشانی' : 'Reset'}
                      </Button>
                    </div>
                  </div>

                  <div
                    onDragOver={(ev) => {
                      ev.preventDefault();
                      setDragActive(true);
                    }}
                    onDragLeave={() => setDragActive(false)}
                    onDrop={(ev) => {
                      ev.preventDefault();
                      setDragActive(false);
                      const f = ev.dataTransfer.files?.[0] ?? null;
                      handleSubTemplateFile(f);
                    }}
                    onClick={() => subTemplateFileRef.current?.click()}
                    className={cn(
                      'flex cursor-pointer flex-col items-center justify-center gap-1 rounded-lg border border-dashed p-4 text-center transition-colors',
                      dragActive
                        ? 'border-accent bg-accent/10'
                        : 'border-hairlineHover bg-surface hover:border-accent',
                    )}
                  >
                    <input
                      ref={subTemplateFileRef}
                      type="file"
                      accept=".html,.htm,.tmpl,text/html"
                      className="hidden"
                      onChange={(ev) => {
                        const f = ev.target.files?.[0] ?? null;
                        handleSubTemplateFile(f);
                        ev.target.value = '';
                      }}
                    />
                    <Upload className="h-4 w-4 text-inkSecondary" />
                    <div className="text-xs font-medium text-ink">
                      {isFa
                        ? 'فایل .html را اینجا بکشید یا کلیک کنید (حداکثر ۵۱۲ کیلوبایت)'
                        : 'Drop an .html file here or click to upload (max 512 KB)'}
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-inkMuted">
                      <span>{isFa ? 'متغیرهای قالب (کپی با کلیک):' : 'Template variables (click to copy):'}</span>
                      <span dir="ltr" className="font-mono">
                        {(new Blob([customHtmlDraft]).size / 1024).toFixed(1)} KB / 512 KB
                      </span>
                    </div>
                    <div dir="ltr" className="flex flex-wrap gap-1.5">
                      {TEMPLATE_VARS.map((v) => (
                        <button
                          key={v}
                          type="button"
                          onClick={() => handleCopy(`tplvar-${v}`, v)}
                          className="rounded-md border border-hairline bg-surface px-2 py-0.5 font-mono text-[10px] text-inkSecondary hover:border-accent hover:text-ink"
                        >
                          {copiedId === `tplvar-${v}` ? '✓ ' + v : v}
                        </button>
                      ))}
                    </div>
                  </div>

                  <textarea
                    dir="ltr"
                    rows={10}
                    value={customHtmlDraft}
                    onChange={(e) => setCustomHtmlDraft(e.target.value)}
                    placeholder="<!doctype html><html><body><h1>{{.PanelTitle}} - {{.Username}}</h1></body></html>"
                    className="w-full rounded-lg border border-hairline bg-surface p-3 font-mono text-xs text-ink focus:border-accent focus:outline-none"
                  />

                  <div className="flex flex-wrap items-center justify-end gap-2">
                    <Button
                      type="button"
                      variant="primary"
                      size="sm"
                      disabled={subTemplateBusy || !customHtmlDraft.trim()}
                      onClick={handleSaveCustomHtml}
                    >
                      <Sparkles className="h-3.5 w-3.5" />
                      {isFa ? 'اعتبارسنجی و ذخیره قالب' : 'Validate & Save HTML'}
                    </Button>
                  </div>
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-hairline pt-3.5">
                <div className="flex flex-wrap items-center gap-2">
                  {previewSubUrl && (
                    <a
                      href={previewSubUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-hairline bg-surface px-3 text-xs font-medium text-ink hover:border-hairlineHover hover:bg-subtle"
                    >
                      <ExternalLink className="h-3.5 w-3.5 text-inkSecondary" />
                      {t.settings.livePreview}
                    </a>
                  )}
                </div>
                <Button type="submit" disabled={saveSettingsMutation.isPending}>
                  {t.settings.saveSettings}
                </Button>
              </div>
            </Card>
          </SettingsSection>
        </form>
      )}

      {activeTab === 'ssl' && isSuper && (
        <div className="space-y-6">
          <SettingsSection
            title={t.settings.tabSSL}
            hint={isFa ? 'حالت TLS، گواهی سفارشی یا ACME خودکار.' : 'TLS termination mode, PEM upload, or ACME.'}
          >
            <Card className="p-4 sm:p-5 space-y-4">
            <div className="grid gap-3.5 md:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.settings.sslMode}
                </label>
                <Select
                  value={sslMode}
                  onChange={(v) => setSslMode(v as SSLMode)}
                  options={[
                    { value: 'none', label: t.settings.sslNone },
                    { value: 'custom', label: t.settings.sslCustom },
                    { value: 'upload', label: t.settings.sslUpload },
                    { value: 'acme', label: t.settings.sslAcme },
                  ]}
                />
              </div>
              {sslMode === 'acme' && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.acmeEmail}
                  </label>
                  <Input
                    dir="ltr"
                    type="email"
                    value={acmeEmail}
                    onChange={(e) => setAcmeEmail(e.target.value)}
                    placeholder="admin@example.com"
                  />
                </div>
              )}
            </div>

            {sslMode === 'custom' && (
              <div className="grid gap-3.5 md:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.certPath}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={certPath}
                    onChange={(e) => setCertPath(e.target.value)}
                    placeholder="/etc/ssl/mixgate/fullchain.pem"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.keyPath}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={keyPath}
                    onChange={(e) => setKeyPath(e.target.value)}
                    placeholder="/etc/ssl/mixgate/privkey.pem"
                  />
                </div>
              </div>
            )}

            {distinctSubDomain && sslMode !== 'acme' && sslMode !== 'none' && (
              <div className="rounded-lg border border-hairline bg-subtle p-3.5 space-y-3">
                <div className="text-xs font-semibold text-ink">
                  {t.settings.subSeparateCert} ({subDomain})
                </div>
                <div className="grid gap-3 md:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs text-inkSecondary">
                      {t.settings.certPath}
                    </label>
                    <Input
                      dir="ltr"
                      className="font-mono text-xs"
                      value={subCertPath}
                      onChange={(e) => setSubCertPath(e.target.value)}
                      placeholder="/etc/ssl/mixgate/sub-fullchain.pem"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-inkSecondary">
                      {t.settings.keyPath}
                    </label>
                    <Input
                      dir="ltr"
                      className="font-mono text-xs"
                      value={subKeyPath}
                      onChange={(e) => setSubKeyPath(e.target.value)}
                      placeholder="/etc/ssl/mixgate/sub-privkey.pem"
                    />
                  </div>
                </div>
              </div>
            )}

            {sslMode === 'upload' && (
              <div className="rounded-lg border border-hairline bg-subtle p-4 space-y-3">
                <div className="max-w-sm">
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.uploadTarget}
                  </label>
                  <Select
                    value={uploadTarget}
                    onChange={(v) => setUploadTarget(v as 'panel' | 'sub')}
                    options={[
                      { value: 'panel', label: t.settings.targetPanel },
                      { value: 'sub', label: t.settings.targetSub },
                    ]}
                  />
                </div>
                <div className="grid gap-3 md:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.settings.certPem}
                    </label>
                    <textarea
                      dir="ltr"
                      rows={5}
                      value={uploadCertPem}
                      onChange={(e) => setUploadCertPem(e.target.value)}
                      placeholder="-----BEGIN CERTIFICATE-----"
                      className="w-full rounded-md border border-hairline bg-panel p-2.5 font-mono text-xs text-ink focus:border-accent focus:outline-none"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.settings.keyPem}
                    </label>
                    <textarea
                      dir="ltr"
                      rows={5}
                      value={uploadKeyPem}
                      onChange={(e) => setUploadKeyPem(e.target.value)}
                      placeholder="-----BEGIN PRIVATE KEY-----"
                      className="w-full rounded-md border border-hairline bg-panel p-2.5 font-mono text-xs text-ink focus:border-accent focus:outline-none"
                    />
                  </div>
                </div>
                <div className="flex justify-end">
                  <Button
                    size="sm"
                    onClick={() =>
                      uploadSslMutation.mutate({
                        target: uploadTarget,
                        cert_pem: uploadCertPem,
                        key_pem: uploadKeyPem,
                      })
                    }
                    disabled={
                      uploadSslMutation.isPending ||
                      !uploadCertPem.trim() ||
                      !uploadKeyPem.trim()
                    }
                  >
                    <Upload className="h-3.5 w-3.5" />
                    {t.settings.uploadPemBtn}
                  </Button>
                </div>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-end gap-2">
              {sslMode === 'acme' && (
                <Button
                  variant="secondary"
                  onClick={() => issueSslMutation.mutate()}
                  disabled={issueSslMutation.isPending}
                >
                  {issueSslMutation.isPending
                    ? lang === 'fa'
                      ? 'در حال صدور گواهی SSL...'
                      : 'Issuing SSL...'
                    : lang === 'fa'
                      ? 'صدور / تمدید فوری SSL'
                      : 'Issue / Renew SSL Now'}
                </Button>
              )}
              <Button
                onClick={() =>
                  saveSslMutation.mutate({
                    mode: sslMode,
                    cert_path: certPath,
                    key_path: keyPath,
                    sub_cert_path: subCertPath,
                    sub_key_path: subKeyPath,
                    acme_email: acmeEmail,
                  })
                }
                disabled={saveSslMutation.isPending}
              >
                {t.settings.saveSettings}
              </Button>
            </div>
          </Card>
          </SettingsSection>

          <SettingsSection
            title={t.settings.certStatusTitle}
            hint={isFa ? 'وضعیت اعتبار و روزهای باقی‌مانده گواهی‌ها.' : 'Live validity and expiry countdown.'}
          >
            <Card className="p-4 sm:p-5 space-y-3">
              {renderLiveSslBadge()}
            {(sslQuery.data?.certificates ?? []).length === 0 ? (
              <p className="text-xs text-inkMuted">{t.settings.noActiveCerts}</p>
            ) : (
              <div className="grid gap-3 md:grid-cols-2">
                {(sslQuery.data?.certificates ?? []).map((cert) => (
                  <div
                    key={`${cert.role}-${cert.domain}`}
                    className="rounded-lg border border-hairline bg-subtle p-3.5 text-xs space-y-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span dir="ltr" className="font-mono font-semibold text-ink">
                        {cert.role.toUpperCase()} · {cert.domain || cert.subject || '-'}
                      </span>
                      {cert.error ? (
                        <Badge tone="rose">Error</Badge>
                      ) : (
                        <div className="flex items-center gap-1.5">
                          <Badge tone={cert.active === false ? 'amber' : 'emerald'}>
                            {cert.active === false ? 'Inactive' : 'Active'}
                          </Badge>
                          <Badge tone={cert.days_left > 14 ? 'emerald' : 'amber'}>
                            {cert.days_left} {t.settings.daysLeft}
                          </Badge>
                        </div>
                      )}
                    </div>
                    {cert.error ? (
                      <div className="text-rose-600 dark:text-rose-400">{cert.error}</div>
                    ) : (
                      <>
                        <div className="text-inkSecondary">
                          {t.settings.issuer}: <span className="text-ink">{cert.issuer}</span>
                        </div>
                        <div className="text-inkSecondary">
                          {t.settings.expires}:{' '}
                          <span dir="ltr" className="font-mono text-ink">
                            {cert.not_after?.slice(0, 10)}
                          </span>
                        </div>
                        {(cert.sans ?? []).length > 0 && (
                          <div className="text-inkSecondary">
                            {t.settings.sans}:{' '}
                            <span dir="ltr" className="font-mono text-inkMuted">
                              {cert.sans.join(', ')}
                            </span>
                          </div>
                        )}
                      </>
                    )}
                  </div>
                ))}
              </div>
            )}
            </Card>
          </SettingsSection>
        </div>
      )}

      {activeTab === 'api' && isSuper && (
        <div className="space-y-5">
          {revealedApiKey && (
            <Card className="border-emerald-500/40 bg-emerald-500/10 p-4 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-emerald-700 dark:text-emerald-300">
                  {t.settings.oneTimeKeyTitle}
                </span>
                <Button size="sm" variant="ghost" onClick={() => setRevealedApiKey('')}>
                  ×
                </Button>
              </div>
              <div className="flex gap-2">
                <Input dir="ltr" readOnly value={revealedApiKey} className="font-mono text-xs" />
                <Button
                  size="sm"
                  onClick={() => handleCopy('new-api-key', revealedApiKey)}
                >
                  {copiedId === 'new-api-key' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedId === 'new-api-key' ? t.copied : t.copy}
                </Button>
              </div>
            </Card>
          )}

          <Card className="p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-ink">{t.settings.apiKeysTitle}</h2>
                <p className="text-xs text-inkMuted">{t.settings.apiKeysSubtitle}</p>
              </div>
              <Button
                size="sm"
                onClick={() => {
                  setNewKeyName('');
                  setNewKeyAdminId(String(currentAdmin.id));
                  setNewKeyRpm('120');
                  setNewKeyScopes(['info:read', 'clients:read', 'clients:write']);
                  setNewKeyExpiry('');
                  setKeyModalOpen(true);
                }}
              >
                <Plus className="h-3.5 w-3.5" />
                {t.settings.newApiKey}
              </Button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-start text-xs">
                <thead className="border-b border-hairline bg-panel text-inkMuted">
                  <tr>
                    <th className="px-3 py-2 text-start font-medium">{t.settings.keyName}</th>
                    <th className="px-3 py-2 text-start font-medium">Prefix</th>
                    <th className="px-3 py-2 text-start font-medium">{t.settings.boundAdmin}</th>
                    <th className="px-3 py-2 text-start font-medium">{t.settings.scopes}</th>
                    <th className="px-3 py-2 text-start font-medium">RPM</th>
                    <th className="px-3 py-2 text-start font-medium">{t.settings.lastUsed}</th>
                    <th className="px-3 py-2 text-end font-medium"></th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-hairline">
                  {(apiKeysQuery.data?.keys ?? []).map((k) => (
                    <tr key={k.id} className="hover:bg-subtle">
                      <td className="px-3 py-2.5 font-medium text-ink">{k.name}</td>
                      <td dir="ltr" className="px-3 py-2.5 font-mono text-emerald-600 dark:text-emerald-400">
                        {k.key_prefix}...
                      </td>
                      <td className="px-3 py-2.5 text-inkSecondary">{k.admin_username || `#${k.admin_id}`}</td>
                      <td className="px-3 py-2.5">
                        <div className="flex flex-wrap gap-1">
                          {k.scopes.map((sc) => (
                            <Badge key={sc} tone="neutral">
                              <span dir="ltr" className="font-mono text-[10px]">{sc}</span>
                            </Badge>
                          ))}
                        </div>
                      </td>
                      <td dir="ltr" className="px-3 py-2.5 font-mono text-inkSecondary">{k.rate_limit_rpm}</td>
                      <td dir="ltr" className="px-3 py-2.5 font-mono text-inkMuted">
                        {k.last_used_at ? new Date(k.last_used_at).toLocaleString() : t.settings.neverUsed}
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="flex items-center justify-end gap-2">
                          <Switch
                            checked={k.enabled}
                            onChange={(val) => toggleKeyMutation.mutate({ id: k.id, enabled: val })}
                          />
                          <Button
                            size="sm"
                            variant="danger"
                            onClick={() => deleteKeyMutation.mutate(k.id)}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                            {t.settings.revoke}
                          </Button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>

          {revealedWhSecret && (
            <Card className="border-emerald-500/40 bg-emerald-500/10 p-4 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-emerald-700 dark:text-emerald-300">
                  {t.settings.oneTimeKeyTitle}
                </span>
                <Button size="sm" variant="ghost" onClick={() => setRevealedWhSecret('')}>
                  ×
                </Button>
              </div>
              <div className="flex gap-2">
                <Input dir="ltr" readOnly value={revealedWhSecret} className="font-mono text-xs" />
                <Button
                  size="sm"
                  onClick={() => handleCopy('new-wh-secret', revealedWhSecret)}
                >
                  {copiedId === 'new-wh-secret' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedId === 'new-wh-secret' ? t.copied : t.copy}
                </Button>
              </div>
            </Card>
          )}

          <Card className="p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-ink">{t.settings.webhooksTitle}</h2>
                <p className="text-xs text-inkMuted">{t.settings.webhooksSubtitle}</p>
              </div>
              <Button
                size="sm"
                onClick={() => {
                  setWhName('');
                  setWhUrl('');
                  setWhSecret('');
                  setWhEvents(['client.created', 'client.expired', 'node.offline']);
                  setWhModalOpen(true);
                }}
              >
                <Plus className="h-3.5 w-3.5" />
                {t.settings.newWebhook}
              </Button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-start text-xs">
                <thead className="border-b border-hairline bg-panel text-inkMuted">
                  <tr>
                    <th className="px-3 py-2 text-start font-medium">{t.settings.webhookName}</th>
                    <th className="px-3 py-2 text-start font-medium">{t.settings.webhookUrl}</th>
                    <th className="px-3 py-2 text-start font-medium">{t.settings.webhookEvents}</th>
                    <th className="px-3 py-2 text-start font-medium">{t.settings.lastDelivery}</th>
                    <th className="px-3 py-2 text-end font-medium"></th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-hairline">
                  {(webhooksQuery.data?.webhooks ?? []).map((wh) => (
                    <tr key={wh.id} className="hover:bg-subtle">
                      <td className="px-3 py-2.5 font-medium text-ink">{wh.name}</td>
                      <td dir="ltr" className="max-w-xs truncate px-3 py-2.5 font-mono text-inkSecondary">
                        {wh.url}
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="flex flex-wrap gap-1">
                          {wh.events.map((ev) => (
                            <Badge key={ev} tone="neutral">
                              <span dir="ltr" className="font-mono text-[10px]">{ev}</span>
                            </Badge>
                          ))}
                        </div>
                      </td>
                      <td className="px-3 py-2.5">
                        {wh.last_status_code > 0 ? (
                          <Badge tone={wh.last_status_code < 300 ? 'emerald' : 'rose'}>
                            HTTP {wh.last_status_code}
                          </Badge>
                        ) : wh.last_error ? (
                          <Badge tone="rose">{wh.last_error}</Badge>
                        ) : (
                          <span className="text-inkMuted">{t.settings.neverUsed}</span>
                        )}
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="flex items-center justify-end gap-2">
                          <Switch
                            checked={wh.enabled}
                            onChange={(val) => toggleWebhookMutation.mutate({ id: wh.id, enabled: val })}
                          />
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => testWebhookMutation.mutate(wh.id)}
                            disabled={testWebhookMutation.isPending}
                          >
                            <Send className="h-3.5 w-3.5" />
                            {t.settings.testDelivery}
                          </Button>
                          <Button
                            size="sm"
                            variant="danger"
                            onClick={() => deleteWebhookMutation.mutate(wh.id)}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        </div>
      )}

      {activeTab === 'telegram' && isSuper && (
        <div className="space-y-6">
          <SettingsSection
            title={t.settings.tabTelegram}
            hint={isFa ? 'ربات گزارش‌دهی، هشدارها و بکاپ شبانه.' : 'Bot token, admin chat IDs, alerts, and nightly backup.'}
          >
          <Card className="p-4 sm:p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <Switch
                checked={tgForm.tg_enabled}
                onChange={(val) => setTgForm((p) => ({ ...p, tg_enabled: val }))}
                label={t.settings.tgEnable}
              />
              <div className="flex flex-wrap gap-2">
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={async () => {
                    try {
                      await saveTgMutation.mutateAsync(commitTgChatDraft(tgForm));
                      testTgReportMutation.mutate();
                    } catch {
                      return;
                    }
                  }}
                  disabled={testTgReportMutation.isPending || saveTgMutation.isPending}
                >
                  <Send className="h-3.5 w-3.5" />
                  {t.settings.tgSendTestReport}
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={async () => {
                    try {
                      if (tgChatDraft.trim()) {
                        await saveTgMutation.mutateAsync(commitTgChatDraft(tgForm));
                      }
                      sendTgBackupMutation.mutate();
                    } catch {
                      return;
                    }
                  }}
                  disabled={sendTgBackupMutation.isPending || saveTgMutation.isPending}
                >
                  <DatabaseBackup className="h-3.5 w-3.5" />
                  {t.settings.tgSendBackupNow}
                </Button>
              </div>
            </div>

            <div className="grid gap-3.5 md:grid-cols-2">
              <div>
                <div className="mb-1 flex items-center justify-between">
                  <label className="text-xs font-medium text-inkSecondary">
                    {t.settings.tgBotToken}
                  </label>
                  {tgForm.has_bot_token && <Badge tone="emerald">Encrypted</Badge>}
                </div>
                <Input
                  dir="ltr"
                  type="password"
                  className="font-mono text-xs"
                  value={tgForm.tg_bot_token ?? ''}
                  onChange={(e) => setTgForm((p) => ({ ...p, tg_bot_token: e.target.value }))}
                  placeholder={tgForm.has_bot_token ? t.settings.tgTokenSaved : '123456789:AAH...'}
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.settings.tgApiBase}
                </label>
                <Input
                  dir="ltr"
                  className="font-mono text-xs"
                  value={tgForm.tg_api_base_url}
                  onChange={(e) => setTgForm((p) => ({ ...p, tg_api_base_url: e.target.value }))}
                  placeholder="https://api.telegram.org"
                />
              </div>
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.settings.tgChatIds}
              </label>
              <TagChips
                values={tgForm.tg_chat_ids}
                draft={tgChatDraft}
                onDraftChange={setTgChatDraft}
                onChange={(vals) => setTgForm((p) => ({ ...p, tg_chat_ids: vals }))}
                placeholder="123456789"
                dir="ltr"
              />
            </div>

            <div className="grid gap-3.5 rounded-lg border border-hairline bg-subtle p-3.5 md:grid-cols-3">
              <div className="flex items-center">
                <Switch
                  checked={tgForm.tg_daily_report_enabled}
                  onChange={(v) => setTgForm((p) => ({ ...p, tg_daily_report_enabled: v }))}
                  label={t.settings.tgDailyEnable}
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.settings.tgDailyTime}
                </label>
                <Input
                  dir="ltr"
                  className="font-mono"
                  value={tgForm.tg_daily_report_time}
                  onChange={(e) => setTgForm((p) => ({ ...p, tg_daily_report_time: e.target.value }))}
                  placeholder="09:00"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.settings.tgTimezone}
                </label>
                <Select
                  value={tgForm.tg_daily_report_timezone}
                  onChange={(v) => setTgForm((p) => ({ ...p, tg_daily_report_timezone: v }))}
                  options={TIMEZONE_OPTIONS}
                />
              </div>
            </div>

            <div className="space-y-3 rounded-lg border border-hairline bg-subtle p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <Switch
                  checked={tgForm.tg_auto_backup_enabled ?? true}
                  onChange={(v) =>
                    setTgForm((p) => ({
                      ...p,
                      tg_auto_backup_enabled: v,
                      tg_backup_enabled: v,
                    }))
                  }
                  label={
                    isFa
                      ? 'بکاپ خودکار شبانه در تلگرام (روزانه ساعت 01:00)'
                      : 'Automated Nightly Telegram Backup (.mgbak)'
                  }
                />
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={sendTgBackupMutation.isPending || saveTgMutation.isPending}
                  onClick={async () => {
                    try {
                      if (tgChatDraft.trim()) {
                        await saveTgMutation.mutateAsync(commitTgChatDraft(tgForm));
                      }
                      sendTgBackupMutation.mutate();
                    } catch {
                      return;
                    }
                  }}
                >
                  <DatabaseBackup className="h-3.5 w-3.5" />
                  {isFa ? 'ارسال بکاپ به تلگرام همین حالا' : 'Send Backup to Telegram Now'}
                </Button>
              </div>
              <div className="grid gap-3.5 md:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {isFa ? 'ساعت اجرای شبانه (HH:MM)' : 'Nightly Backup Time (HH:MM)'}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono"
                    value={tgForm.tg_backup_time || '01:00'}
                    onChange={(e) => setTgForm((p) => ({ ...p, tg_backup_time: e.target.value }))}
                    placeholder="01:00"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {isFa ? 'منطقه زمانی بکاپ' : 'Backup Timezone'}
                  </label>
                  <Select
                    value={tgForm.tg_backup_timezone || 'Asia/Tehran'}
                    onChange={(v) => setTgForm((p) => ({ ...p, tg_backup_timezone: v }))}
                    options={BACKUP_TIMEZONE_OPTIONS}
                  />
                </div>
              </div>
            </div>

            <div className="rounded-lg border border-hairline bg-subtle p-3.5 space-y-2.5">
              <div className="text-xs font-semibold text-ink">{t.settings.tgAlertsTitle}</div>
              <div className="grid gap-2.5 sm:grid-cols-2">
                <Switch
                  checked={tgForm.tg_alerts_node_status}
                  onChange={(v) => setTgForm((p) => ({ ...p, tg_alerts_node_status: v }))}
                  label={t.settings.tgAlertNodes}
                />
                <Switch
                  checked={tgForm.tg_alerts_tunnel_status}
                  onChange={(v) => setTgForm((p) => ({ ...p, tg_alerts_tunnel_status: v }))}
                  label={t.settings.tgAlertTunnels}
                />
                <Switch
                  checked={tgForm.tg_alerts_security_ban}
                  onChange={(v) => setTgForm((p) => ({ ...p, tg_alerts_security_ban: v }))}
                  label={t.settings.tgAlertSecurity}
                />
                <Switch
                  checked={tgForm.tg_alerts_client_limits}
                  onChange={(v) => setTgForm((p) => ({ ...p, tg_alerts_client_limits: v }))}
                  label={t.settings.tgAlertClients}
                />
              </div>
            </div>

            <div className="flex justify-end">
              <Button
                onClick={() => saveTgMutation.mutate(commitTgChatDraft(tgForm))}
                disabled={saveTgMutation.isPending}
              >
                {t.settings.saveSettings}
              </Button>
            </div>
          </Card>
          </SettingsSection>

          <SettingsSection
            title={t.settings.notifLogsTitle}
            hint={isFa ? 'تاریخچه ارسال پیام‌ها و خطاها.' : 'Recent delivery status and errors.'}
          >
          <Card className="overflow-hidden">
            <div className="border-b border-hairline bg-panel px-4 py-3 text-xs font-semibold text-ink">
              {t.settings.notifLogsTitle}
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-start text-xs">
                <thead className="border-b border-hairline bg-panel text-inkMuted">
                  <tr>
                    <th className="px-4 py-2 text-start font-medium">{t.settings.auditTime}</th>
                    <th className="px-4 py-2 text-start font-medium">Channel</th>
                    <th className="px-4 py-2 text-start font-medium">Event</th>
                    <th className="px-4 py-2 text-start font-medium">Status</th>
                    <th className="px-4 py-2 text-start font-medium">{t.settings.auditDetails}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-hairline">
                  {(tgQuery.data?.logs ?? []).map((log) => (
                    <tr key={log.id} className="hover:bg-subtle">
                      <td dir="ltr" className="whitespace-nowrap px-4 py-2 font-mono text-inkMuted">
                        {new Date(log.created_at).toLocaleString()}
                      </td>
                      <td className="px-4 py-2 uppercase text-inkSecondary">{log.channel}</td>
                      <td dir="ltr" className="px-4 py-2 font-mono text-ink">{log.event_type}</td>
                      <td className="px-4 py-2">
                        <Badge tone={log.status === 'sent' ? 'emerald' : 'rose'}>
                          {log.status}
                        </Badge>
                      </td>
                      <td className="max-w-md truncate px-4 py-2 text-inkMuted">
                        {log.error_message || log.summary}
                      </td>
                    </tr>
                  ))}
                  {(tgQuery.data?.logs ?? []).length === 0 && (
                    <tr>
                      <td colSpan={5} className="px-4 py-6 text-center text-inkMuted">
                        {t.settings.noNotifLogs}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </Card>
          </SettingsSection>
        </div>
      )}

      {activeTab === 'backup' && isSuper && (
        <div className="space-y-6">
          <SettingsSection title={t.settings.backupTitle} hint={t.settings.backupSubtitle}>
            <Card className="p-4 sm:p-5 space-y-4">
              <Button onClick={handleDownloadBackup} disabled={backupBusy}>
                <Download className="h-4 w-4" />
                {t.settings.downloadBackupBtn}
              </Button>

              <div className="border-t border-hairline pt-4 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-xs font-semibold text-ink">{t.settings.passphraseTitle}</h3>
                  <Badge tone={backupInfoQuery.data?.has_passphrase ? 'emerald' : 'neutral'}>
                    {backupInfoQuery.data?.has_passphrase
                      ? t.settings.passphraseActive
                      : t.settings.passphraseMaster}
                  </Badge>
                </div>
                <div className="flex gap-2">
                  <Input
                    type="password"
                    value={backupPassphraseDraft}
                    onChange={(e) => setBackupPassphraseDraft(e.target.value)}
                    placeholder={t.settings.passphraseInput}
                  />
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => savePassphraseMutation.mutate(backupPassphraseDraft)}
                    disabled={savePassphraseMutation.isPending}
                  >
                    {t.settings.savePassphrase}
                  </Button>
                </div>
              </div>
            </Card>
          </SettingsSection>

          <SettingsSection title={t.settings.restoreTitle} hint={t.settings.restoreSubtitle}>
            <Card className="p-4 sm:p-5 space-y-4">
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.settings.selectBackupFile}
                </label>
                <Input
                  type="file"
                  accept=".mgbak,application/octet-stream"
                  onChange={(e) => setRestoreFile(e.target.files?.[0] ?? null)}
                />
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.settings.restorePassphraseOpt}
                </label>
                <Input
                  type="password"
                  value={restorePassphrase}
                  onChange={(e) => setRestorePassphrase(e.target.value)}
                  placeholder="••••••••"
                />
              </div>

              <Button
                variant="danger"
                disabled={!restoreFile || backupBusy}
                onClick={() => setRestoreConfirmOpen(true)}
              >
                <ArchiveRestore className="h-4 w-4" />
                {t.settings.restoreBtn}
              </Button>
            </Card>
          </SettingsSection>
        </div>
      )}

      {activeTab === 'security' && (
        <div className="space-y-6">
          <SettingsSection
            title={t.settings.changePassword}
            hint={isFa ? 'به‌روزرسانی رمز عبور حساب مدیریت فعلی.' : 'Update your administrator account password.'}
          >
            <Card className="p-4 sm:p-5">
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  changePwdMutation.mutate({
                    current_password: currentPassword,
                    new_password: newPassword,
                  });
                }}
                className="space-y-3.5"
              >
                <div className="grid gap-3.5 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.settings.currentPassword}
                    </label>
                    <Input
                      type="password"
                      required
                      value={currentPassword}
                      onChange={(e) => setCurrentPassword(e.target.value)}
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.admins.newPasswordMin}
                    </label>
                    <Input
                      type="password"
                      required
                      minLength={8}
                      value={newPassword}
                      onChange={(e) => setNewPassword(e.target.value)}
                    />
                  </div>
                </div>
                <div className="flex justify-end">
                  <Button type="submit" disabled={changePwdMutation.isPending}>
                    {t.admins.updatePassword}
                  </Button>
                </div>
              </form>
            </Card>
          </SettingsSection>

          <SettingsSection
            title={t.settings.totpTitle}
            hint={isFa ? 'احراز هویت دومرحله‌ای با برنامه‌های استاندارد TOTP.' : 'Protect sign-in with a 6-digit TOTP authenticator.'}
          >
            <Card className="p-4 sm:p-5">
              <div className="mb-3 flex items-center justify-between">
                <span className="text-xs font-medium text-inkSecondary">2FA Status</span>
                <Badge tone={currentAdmin.totp_enabled ? 'emerald' : 'neutral'} dot>
                  {currentAdmin.totp_enabled ? t.active : t.disabled}
                </Badge>
              </div>

              {!currentAdmin.totp_enabled ? (
                <div className="space-y-4">
                  {!totpQrDataUrl ? (
                    <Button onClick={startTotpSetup}>{t.settings.generate2FA}</Button>
                  ) : (
                    <form onSubmit={enableTotp} className="space-y-4">
                      <div className="flex flex-col items-center gap-3 rounded-lg border border-hairline bg-subtle p-4">
                        <img src={totpQrDataUrl} alt="TOTP QR Code" className="h-44 w-44 rounded-md bg-white p-2" />
                        <div className="text-center">
                          <div className="text-[11px] text-inkMuted">{t.settings.manualKey}</div>
                          <code dir="ltr" className="font-mono text-xs text-emerald-600 dark:text-emerald-400">
                            {totpSecret}
                          </code>
                        </div>
                      </div>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">
                          {t.settings.verifyCode}
                        </label>
                        <Input
                          inputMode="numeric"
                          maxLength={6}
                          required
                          dir="ltr"
                          value={totpCode}
                          onChange={(e) => setTotpCode(e.target.value)}
                          placeholder="123456"
                          className="font-mono tracking-widest"
                        />
                      </div>
                      <Button type="submit">{t.settings.activate2FA}</Button>
                    </form>
                  )}
                </div>
              ) : (
                <form onSubmit={disableTotp} className="space-y-4">
                  <Input
                    inputMode="numeric"
                    maxLength={6}
                    required
                    dir="ltr"
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                    placeholder="123456"
                    className="font-mono tracking-widest"
                  />
                  <Button type="submit" variant="danger">
                    {t.settings.disable2FA}
                  </Button>
                </form>
              )}
            </Card>
          </SettingsSection>

          {isSuper && (
            <SettingsSection
              title={t.settings.tabAudit}
              hint={isFa ? 'گزارش فعالیت‌های مدیریتی و امنیتی.' : 'Recent administrative and security events.'}
            >
            <Card className="overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-hairline bg-panel px-4 py-3">
                <span className="text-xs font-semibold text-ink">{t.settings.tabAudit}</span>
                <div className="w-64">
                  <Input
                    value={auditSearch}
                    onChange={(e) => setAuditSearch(e.target.value)}
                    placeholder={t.settings.auditSearch}
                    className="text-xs"
                  />
                </div>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-start text-xs">
                  <thead className="border-b border-hairline bg-panel text-inkMuted">
                    <tr>
                      <th className="px-4 py-2.5 text-start font-medium">{t.settings.auditTime}</th>
                      <th className="px-4 py-2.5 text-start font-medium">{t.settings.auditActor}</th>
                      <th className="px-4 py-2.5 text-start font-medium">{t.settings.auditAction}</th>
                      <th className="px-4 py-2.5 text-start font-medium">{t.settings.auditIP}</th>
                      <th className="px-4 py-2.5 text-start font-medium">{t.settings.auditDetails}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-hairline">
                    {(auditQuery.data?.logs ?? []).map((log) => (
                      <tr key={log.id} className="hover:bg-subtle">
                        <td dir="ltr" className="whitespace-nowrap px-4 py-2.5 font-mono text-inkMuted">
                          {new Date(log.created_at).toLocaleString()}
                        </td>
                        <td className="px-4 py-2.5 font-medium text-ink">{log.admin_username || 'system'}</td>
                        <td dir="ltr" className="px-4 py-2.5 font-mono text-emerald-600 dark:text-emerald-400">
                          {log.action}
                        </td>
                        <td dir="ltr" className="px-4 py-2.5 font-mono text-inkMuted">
                          {log.ip_address}
                        </td>
                        <td dir="ltr" className="max-w-xs truncate px-4 py-2.5 font-mono text-inkMuted">
                          {log.details_json}
                        </td>
                      </tr>
                    ))}
                    {(auditQuery.data?.logs ?? []).length === 0 && (
                      <tr>
                        <td colSpan={5} className="px-4 py-8 text-center text-inkMuted">
                          {t.settings.noAudit}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </Card>
            </SettingsSection>
          )}
        </div>
      )}

      <Modal
        open={keyModalOpen}
        title={t.settings.newApiKey}
        onClose={() => setKeyModalOpen(false)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setKeyModalOpen(false)}>
              {t.cancel}
            </Button>
            <Button
              onClick={() =>
                createKeyMutation.mutate({
                  name: newKeyName.trim(),
                  admin_id: Number(newKeyAdminId) || currentAdmin.id,
                  rate_limit_rpm: Number(newKeyRpm) || 120,
                  scopes: newKeyScopes,
                  expires_at: newKeyExpiry ? `${newKeyExpiry}T23:59:59Z` : undefined,
                  enabled: true,
                })
              }
              disabled={createKeyMutation.isPending || !newKeyName.trim() || newKeyScopes.length === 0}
            >
              {t.create}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {t.settings.keyName}
            </label>
            <Input
              value={newKeyName}
              onChange={(e) => setNewKeyName(e.target.value)}
              placeholder="Telegram Sales Bot"
            />
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.settings.boundAdmin}
              </label>
              <Select
                value={newKeyAdminId}
                onChange={setNewKeyAdminId}
                options={(adminsQuery.data?.admins ?? [currentAdmin]).map((a) => ({
                  value: String(a.id),
                  label: `${a.username} (${a.role})`,
                }))}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.settings.rpmLimit}
              </label>
              <Input
                type="number"
                min={1}
                max={60000}
                dir="ltr"
                className="font-mono"
                value={newKeyRpm}
                onChange={(e) => setNewKeyRpm(e.target.value)}
              />
            </div>
          </div>
          <div>
            <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
              {t.settings.scopes}
            </label>
            <MultiSelect
              values={newKeyScopes}
              onChange={setNewKeyScopes}
              options={availableScopes.map((sc) => ({ value: sc, label: sc }))}
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {t.settings.expiresAtOptional}
            </label>
            <DateDurationPicker value={newKeyExpiry} onChange={setNewKeyExpiry} />
          </div>
        </div>
      </Modal>

      <Modal
        open={whModalOpen}
        title={t.settings.newWebhook}
        onClose={() => setWhModalOpen(false)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setWhModalOpen(false)}>
              {t.cancel}
            </Button>
            <Button
              onClick={() =>
                createWebhookMutation.mutate({
                  name: whName.trim(),
                  url: whUrl.trim(),
                  secret: whSecret.trim() || undefined,
                  events: whEvents,
                  enabled: true,
                })
              }
              disabled={
                createWebhookMutation.isPending ||
                !whName.trim() ||
                !whUrl.trim() ||
                whEvents.length === 0
              }
            >
              {t.create}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {t.settings.webhookName}
            </label>
            <Input
              value={whName}
              onChange={(e) => setWhName(e.target.value)}
              placeholder="Billing Notification Hook"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {t.settings.webhookUrl}
            </label>
            <Input
              dir="ltr"
              value={whUrl}
              onChange={(e) => setWhUrl(e.target.value)}
              placeholder="https://bot.example.com/mixgate/webhook"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {t.settings.webhookSecret}
            </label>
            <Input
              dir="ltr"
              className="font-mono text-xs"
              value={whSecret}
              onChange={(e) => setWhSecret(e.target.value)}
              placeholder="whsec_..."
            />
          </div>
          <div>
            <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
              {t.settings.webhookEvents}
            </label>
            <MultiSelect
              values={whEvents}
              onChange={setWhEvents}
              options={availableEvents.map((ev) => ({ value: ev, label: ev }))}
            />
          </div>
        </div>
      </Modal>

      <Modal
        open={subPreviewOpen}
        title={
          isFa
            ? `پیش‌نمایش زنده صفحه اشتراک (${subPreviewTheme})`
            : `Live Subscription Page Preview (${subPreviewTheme})`
        }
        onClose={() => setSubPreviewOpen(false)}
        size="lg"
      >
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              {SUB_THEMES.map((th) => (
                <Button
                  key={th.id}
                  type="button"
                  size="sm"
                  variant={subPreviewTheme === th.id ? 'primary' : 'secondary'}
                  onClick={() => {
                    setSubPreviewSrcDoc(null);
                    setSubPreviewTheme(th.id);
                    setSubPreviewNonce((n) => n + 1);
                  }}
                >
                  {isFa ? th.nameFa.split(' ')[0] : th.nameEn}
                </Button>
              ))}
              {(hasCustomSaved || customHtmlDraft.trim()) && (
                <Button
                  type="button"
                  size="sm"
                  variant={subPreviewTheme === 'custom' ? 'primary' : 'secondary'}
                  onClick={() => openSubPreview('custom', Boolean(customHtmlDraft.trim()))}
                >
                  {isFa ? 'سفارشی' : 'Custom'}
                </Button>
              )}
            </div>
            <div className="flex items-center gap-1.5">
              <Button
                type="button"
                size="sm"
                variant={subPreviewViewport === 'desktop' ? 'primary' : 'secondary'}
                onClick={() => setSubPreviewViewport('desktop')}
              >
                <Monitor className="h-3.5 w-3.5" />
              </Button>
              <Button
                type="button"
                size="sm"
                variant={subPreviewViewport === 'mobile' ? 'primary' : 'secondary'}
                onClick={() => setSubPreviewViewport('mobile')}
              >
                <Smartphone className="h-3.5 w-3.5" />
              </Button>
              <Button
                type="button"
                size="sm"
                variant="secondary"
                onClick={() => {
                  const next = subPreviewLang === 'en' ? 'fa' : 'en';
                  setSubPreviewLang(next);
                  setSubPreviewNonce((n) => n + 1);
                }}
              >
                {subPreviewLang === 'en' ? 'FA' : 'EN'}
              </Button>
            </div>
          </div>

          <div className="flex justify-center rounded-xl border border-hairline bg-subtle p-2">
            <iframe
              key={`${subPreviewTheme}-${subPreviewLang}-${subPreviewNonce}`}
              title="Subscription Page Preview"
              src={
                subPreviewSrcDoc
                  ? undefined
                  : `${api.getSubTemplatePreviewUrl(subPreviewTheme, subPreviewLang)}&_t=${subPreviewNonce}`
              }
              srcDoc={subPreviewSrcDoc ?? undefined}
              className={cn(
                'h-[540px] rounded-lg border border-hairline bg-black transition-all',
                subPreviewViewport === 'mobile' ? 'w-[390px]' : 'w-full',
              )}
            />
          </div>
        </div>
      </Modal>

      <Modal
        open={restoreConfirmOpen}
        title={t.settings.restoreConfirmTitle}
        onClose={() => setRestoreConfirmOpen(false)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setRestoreConfirmOpen(false)}>
              {t.cancel}
            </Button>
            <Button variant="danger" onClick={handleConfirmRestore} disabled={backupBusy}>
              <ArchiveRestore className="h-3.5 w-3.5" />
              {t.settings.restoreBtn}
            </Button>
          </>
        }
      >
        <div className="flex items-start gap-3 text-xs text-inkSecondary">
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-500" />
          <div className="space-y-2">
            <p>{t.settings.restoreConfirmWarn}</p>
            {restoreFile && (
              <div dir="ltr" className="rounded border border-hairline bg-subtle px-2.5 py-1.5 font-mono text-ink">
                {restoreFile.name} ({Math.round(restoreFile.size / 1024)} KB)
              </div>
            )}
          </div>
        </div>
      </Modal>
    </div>
  );
}
