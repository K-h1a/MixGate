import React, { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import QRCode from 'qrcode';
import {
  AlertTriangle,
  ArchiveRestore,
  Bot,
  Check,
  CheckCircle2,
  Copy,
  DatabaseBackup,
  Download,
  ExternalLink,
  Globe,
  KeyRound,
  Link2,
  Lock,
  Plus,
  Send,
  ShieldCheck,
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
import { Switch } from '../components/ui/Controls';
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

  const [subTheme, setSubTheme] = useState<SubTheme>('carbon_dark');
  const [subBrandTitle, setSubBrandTitle] = useState('MixGate');
  const [subSupportUrl, setSubSupportUrl] = useState('');
  const [subAnnouncement, setSubAnnouncement] = useState('');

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
    enabled: isSuper && activeTab === 'ssl',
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
    setPanelPort(String(s.panel_port));
    setSubPort(String(s.sub_port));
    setGlobalDns(s.global_dns);
    setPanelEnabled(s.panel_enabled);
    const normalizedTheme: SubTheme =
      s.sub_theme === 'emerald_glass' || s.sub_theme === 'minimal_light'
        ? s.sub_theme
        : 'carbon_dark';
    setSubTheme(normalizedTheme);
    setSubBrandTitle(s.sub_brand_title || 'MixGate');
    setSubSupportUrl(s.sub_support_url || '');
    setSubAnnouncement(s.sub_announcement || '');
    setAutoProfile(s.autoconfig_default_profile || 'hybrid_wg_reality');
    setAutoUpdateAgents(s.auto_update_agents ?? true);
    setEngineStealthAlias(s.engine_stealth_alias || 'mg-engine');
    setAntiBanPrivate(s.antiban_block_private ?? true);
    setAntiBanTorrent(s.antiban_block_bittorrent ?? true);
    setAntiBanPorts(s.antiban_block_abuse_ports ?? true);
  }, [settingsQuery.data]);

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
      panel_port: Number(panelPort),
      sub_port: Number(subPort),
      global_dns: globalDns,
      panel_enabled: panelEnabled,
      sub_theme: subTheme,
      sub_brand_title: subBrandTitle,
      sub_support_url: subSupportUrl,
      sub_announcement: subAnnouncement,
      autoconfig_default_profile: autoProfile,
      auto_update_agents: autoUpdateAgents,
      engine_stealth_alias: engineStealthAlias.trim() || 'mg-engine',
      antiban_block_private: antiBanPrivate,
      antiban_block_bittorrent: antiBanTorrent,
      antiban_block_abuse_ports: antiBanPorts,
    });
  };

  const saveSslMutation = useMutation({
    mutationFn: api.updateSSLSettings,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['settings-ssl'] });
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      setFeedback({ type: 'ok', text: t.settings.savedOk });
    },
    onError: (err) => showError(err, 'Failed to update SSL settings'),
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

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-ink">{t.settings.title}</h1>
      </div>

      <div className="flex flex-wrap gap-1.5 border-b border-hairline pb-3">
        {tabs
          .filter((tab) => !tab.superOnly || isSuper)
          .map((tab) => (
            <Button
              key={tab.id}
              size="sm"
              variant={activeTab === tab.id ? 'primary' : 'secondary'}
              onClick={() => {
                setFeedback(null);
                setActiveTab(tab.id);
              }}
            >
              {tab.icon}
              {tab.label}
            </Button>
          ))}
      </div>

      {feedback && (
        <div
          className={
            feedback.type === 'ok'
              ? 'flex items-center gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2 text-xs text-emerald-700 dark:text-emerald-400'
              : 'rounded-md border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-xs text-rose-600 dark:text-rose-400'
          }
        >
          {feedback.type === 'ok' && <CheckCircle2 className="h-4 w-4 shrink-0" />}
          <span>{feedback.text}</span>
        </div>
      )}

      {activeTab === 'general' && isSuper && (
        <Card className="p-5">
          <form onSubmit={submitCoreSettings} className="space-y-4">
            <div className="rounded-lg border border-hairline bg-subtle p-3.5 space-y-2">
              <Switch
                checked={panelEnabled}
                onChange={setPanelEnabled}
                label={t.settings.panelEnabled}
              />
              {!panelEnabled && (
                <div className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                  <span>{t.settings.panelDisabledWarn}</span>
                </div>
              )}
            </div>

            <div className="grid gap-3.5 md:grid-cols-2">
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
            </div>

            <div className="grid gap-3.5 md:grid-cols-2">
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

            <div className="rounded-lg border border-hairline bg-subtle p-3.5 space-y-2">
              <Switch
                checked={autoUpdateAgents}
                onChange={setAutoUpdateAgents}
                label={t.settings.autoUpdateAgents}
              />
              <p className="text-[11px] text-inkMuted">{t.settings.autoUpdateAgentsDesc}</p>
            </div>

            <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/5 p-4 space-y-3">
              <div>
                <div className="text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                  {t.settings.antiBanTitle}
                </div>
                <p className="mt-0.5 text-[11px] text-inkMuted">{t.settings.antiBanSubtitle}</p>
              </div>
              <div className="grid gap-3 md:grid-cols-2">
                <div>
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
                  <p className="mt-1 text-[11px] text-inkMuted">{t.settings.engineStealthAliasHint}</p>
                </div>
              </div>
              <div className="space-y-2 pt-1">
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
            </div>

            <div className="flex justify-end">
              <Button type="submit" disabled={saveSettingsMutation.isPending}>
                {t.settings.saveSettings}
              </Button>
            </div>
          </form>
        </Card>
      )}

      {activeTab === 'sub' && isSuper && (
        <Card className="p-5">
          <form onSubmit={submitCoreSettings} className="space-y-4">
            <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/5 p-3.5 text-xs space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-emerald-700 dark:text-emerald-400">
                  {t.settings.resolvedEndpoint}
                </span>
                <Badge tone="emerald">{liveSourceLabel}</Badge>
              </div>
              <div className="text-[11px] text-inkMuted">{t.settings.fallbackOrder}</div>
              <div dir="ltr" className="flex flex-wrap items-center gap-3 pt-0.5 font-mono">
                <span className="text-ink">Host: {liveResolvedHost}</span>
                {settings && (
                  <span className="text-emerald-600 dark:text-emerald-400">
                    URL: {settings.effective_sub_url}/sub/:token
                  </span>
                )}
              </div>
            </div>

            <div className="grid gap-3.5 md:grid-cols-2">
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

            <div className="space-y-2">
              <label className="block text-xs font-medium text-inkSecondary">
                {t.settings.subTheme}
              </label>
              <Select
                value={subTheme}
                onChange={(v) => setSubTheme(v as SubTheme)}
                options={[
                  { value: 'carbon_dark', label: t.settings.themeCarbon },
                  { value: 'emerald_glass', label: t.settings.themeEmerald },
                  { value: 'minimal_light', label: t.settings.themeLight },
                ]}
              />
              <div className="grid gap-2.5 pt-1 sm:grid-cols-3">
                {(
                  [
                    {
                      id: 'carbon_dark',
                      name: t.settings.themeCarbon,
                      preview: 'bg-zinc-950 text-zinc-100 border-zinc-800',
                      dot: 'bg-emerald-500',
                    },
                    {
                      id: 'emerald_glass',
                      name: t.settings.themeEmerald,
                      preview: 'bg-emerald-950 text-emerald-50 border-emerald-700/50',
                      dot: 'bg-teal-400',
                    },
                    {
                      id: 'minimal_light',
                      name: t.settings.themeLight,
                      preview: 'bg-zinc-100 text-zinc-900 border-zinc-300',
                      dot: 'bg-emerald-600',
                    },
                  ] as const
                ).map((th) => (
                  <button
                    key={th.id}
                    type="button"
                    onClick={() => setSubTheme(th.id)}
                    className={cn(
                      'flex items-center justify-between rounded-lg border px-3 py-2.5 text-xs font-medium transition-all',
                      th.preview,
                      subTheme === th.id && 'ring-2 ring-emerald-500',
                    )}
                  >
                    <span className="flex items-center gap-2">
                      <span className={cn('h-2.5 w-2.5 rounded-full', th.dot)} />
                      {th.name}
                    </span>
                    {subTheme === th.id && <Check className="h-3.5 w-3.5 text-emerald-400" />}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid gap-3.5 md:grid-cols-2">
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

            <div className="flex flex-wrap items-center justify-between gap-2">
              {previewSubUrl && (
                <a
                  href={previewSubUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1.5 rounded-md border border-hairline bg-subtle px-3 py-1.5 text-xs font-medium text-ink hover:border-hairlineHover"
                >
                  <ExternalLink className="h-3.5 w-3.5 text-emerald-500" />
                  {t.settings.livePreview}
                </a>
              )}
              <Button type="submit" disabled={saveSettingsMutation.isPending}>
                {t.settings.saveSettings}
              </Button>
            </div>
          </form>
        </Card>
      )}

      {activeTab === 'ssl' && isSuper && (
        <div className="space-y-4">
          <Card className="p-5 space-y-4">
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

            <div className="flex justify-end">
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

          <Card className="p-5 space-y-3">
            <h3 className="text-sm font-semibold text-ink">{t.settings.certStatusTitle}</h3>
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
                        <Badge tone={cert.days_left > 14 ? 'emerald' : 'amber'}>
                          {cert.days_left} {t.settings.daysLeft}
                        </Badge>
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
        <div className="space-y-4">
          <Card className="p-5 space-y-4">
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
                  onClick={() => testTgReportMutation.mutate()}
                  disabled={testTgReportMutation.isPending}
                >
                  <Send className="h-3.5 w-3.5" />
                  {t.settings.tgSendTestReport}
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => sendTgBackupMutation.mutate()}
                  disabled={sendTgBackupMutation.isPending}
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
                  disabled={sendTgBackupMutation.isPending}
                  onClick={() => sendTgBackupMutation.mutate()}
                >
                  <DatabaseBackup className="h-3.5 w-3.5 text-emerald-500" />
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
                onClick={() => saveTgMutation.mutate(tgForm)}
                disabled={saveTgMutation.isPending}
              >
                {t.settings.saveSettings}
              </Button>
            </div>
          </Card>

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
        </div>
      )}

      {activeTab === 'backup' && isSuper && (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card className="p-5 space-y-4">
            <div>
              <h2 className="text-sm font-semibold text-ink">{t.settings.backupTitle}</h2>
              <p className="mt-0.5 text-xs text-inkMuted">{t.settings.backupSubtitle}</p>
            </div>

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
              <p className="text-xs text-inkMuted">{t.settings.passphraseSubtitle}</p>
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

          <Card className="p-5 space-y-4">
            <div>
              <h2 className="text-sm font-semibold text-ink">{t.settings.restoreTitle}</h2>
              <p className="mt-0.5 text-xs text-inkMuted">{t.settings.restoreSubtitle}</p>
            </div>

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
        </div>
      )}

      {activeTab === 'security' && (
        <div className="space-y-5">
          <div className="grid gap-4 lg:grid-cols-2">
            <Card className="p-5">
              <div className="mb-4 flex items-center gap-2">
                <KeyRound className="h-4 w-4 text-emerald-500" />
                <h2 className="text-sm font-semibold text-ink">{t.settings.changePassword}</h2>
              </div>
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
                <Button type="submit" disabled={changePwdMutation.isPending}>
                  {t.admins.updatePassword}
                </Button>
              </form>
            </Card>

            <Card className="p-5">
              <div className="mb-4 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <ShieldCheck className="h-4 w-4 text-emerald-500" />
                  <h2 className="text-sm font-semibold text-ink">{t.settings.totpTitle}</h2>
                </div>
                <Badge tone={currentAdmin.totp_enabled ? 'emerald' : 'neutral'}>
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
          </div>

          {isSuper && (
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
