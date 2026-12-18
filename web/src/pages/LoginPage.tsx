import React, { useState } from 'react';
import { KeyRound, Languages, Lock, Moon, Shield, Sun, User } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { getBasePath } from '../lib/basePath';
import { useI18n } from '../i18n/I18nContext';
import { useTheme } from '../theme/ThemeContext';
import type { Admin } from '../types';
import { Button, Card, Input } from '../components/ui/Primitives';

interface LoginPageProps {
  onSuccess: (admin: Admin) => void;
}

export function LoginPage({ onSuccess }: LoginPageProps) {
  const { lang, toggleLang, t } = useI18n();
  const { theme, toggleTheme } = useTheme();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [requiresTotp, setRequiresTotp] = useState(false);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const res = await api.login({
        username: username.trim(),
        password,
        totp_code: requiresTotp ? totpCode.trim() : undefined,
      });
      onSuccess(res.admin);
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.totpRequired) {
          setRequiresTotp(true);
          setError(t.login.totpPrompt);
        } else {
          setError(err.message);
        }
      } else {
        setError(t.login.serverUnreachable);
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="relative flex min-h-screen items-center justify-center bg-canvas p-4">
      <div className="absolute end-4 top-4 flex items-center gap-2">
        <button
          type="button"
          onClick={toggleTheme}
          title={theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
          aria-label={theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
          className="inline-flex items-center justify-center rounded-md border border-hairline bg-surface p-1.5 text-inkSecondary transition-colors hover:border-hairlineHover hover:text-ink"
        >
          {theme === 'dark' ? (
            <Sun className="h-3.5 w-3.5 text-amber-400" />
          ) : (
            <Moon className="h-3.5 w-3.5 text-inkSecondary" />
          )}
        </button>
        <button
          type="button"
          onClick={toggleLang}
          className="inline-flex items-center gap-1.5 rounded-md border border-hairline bg-surface px-2.5 py-1.5 text-xs font-medium text-inkSecondary transition-colors hover:border-hairlineHover hover:text-ink"
        >
          <Languages className="h-3.5 w-3.5 text-emerald-500" />
          <span>{lang === 'en' ? 'فارسی' : 'English'}</span>
        </button>
      </div>

      <div className="w-full max-w-sm">
        <div className="mb-6 text-center">
          <div className="mx-auto mb-3 flex h-11 w-11 items-center justify-center rounded-lg border border-emerald-500/25 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400">
            <Shield className="h-5 w-5" />
          </div>
          <h1 className="text-xl font-semibold tracking-tight text-ink">{t.appName}</h1>
          <p className="mt-1 text-xs text-inkMuted">
            {t.login.portal}{' '}
            <span dir="ltr" className="font-mono text-emerald-600 dark:text-emerald-400">
              {getBasePath() || '/'}
            </span>
          </p>
        </div>

        <Card className="p-5">
          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                {t.login.username}
              </label>
              <div className="relative">
                <User className="pointer-events-none absolute start-2.5 top-2 h-4 w-4 text-inkMuted" />
                <Input
                  type="text"
                  autoComplete="username"
                  required
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="ps-8"
                  placeholder="admin"
                />
              </div>
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                {t.login.password}
              </label>
              <div className="relative">
                <Lock className="pointer-events-none absolute start-2.5 top-2 h-4 w-4 text-inkMuted" />
                <Input
                  type="password"
                  autoComplete="current-password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="ps-8"
                  placeholder="••••••••••••"
                />
              </div>
            </div>

            {requiresTotp && (
              <div>
                <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                  {t.login.totpLabel}
                </label>
                <div className="relative">
                  <KeyRound className="pointer-events-none absolute start-2.5 top-2 h-4 w-4 text-inkMuted" />
                  <Input
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    required
                    dir="ltr"
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                    className="ps-8 font-mono tracking-widest"
                    placeholder="000000"
                  />
                </div>
              </div>
            )}

            {error && (
              <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-400">
                {error}
              </div>
            )}

            <Button type="submit" disabled={loading} className="w-full py-2">
              {loading ? t.login.verifying : requiresTotp ? t.login.verifySignIn : t.login.signIn}
            </Button>
          </form>
        </Card>
      </div>
    </div>
  );
}
