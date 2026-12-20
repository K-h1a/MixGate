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
    <div className="relative flex min-h-screen items-center justify-center p-4">
      <div className="absolute end-5 top-5">
        <div className="glass-pill inline-flex items-center gap-1 rounded-full p-1">
          <button
            type="button"
            onClick={toggleTheme}
            title={theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
            aria-label={theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
            className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium text-inkSecondary transition-colors hover:bg-elevated hover:text-ink"
          >
            {theme === 'dark' ? (
              <Sun className="h-3.5 w-3.5 text-[#ff9f0a]" />
            ) : (
              <Moon className="h-3.5 w-3.5 text-[#5856d6]" />
            )}
          </button>
          <span className="h-3.5 w-px bg-hairline" />
          <button
            type="button"
            onClick={toggleLang}
            className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium text-inkSecondary transition-colors hover:bg-elevated hover:text-ink"
          >
            <Languages className="h-3.5 w-3.5 text-accent" />
            <span>{({ en: 'فارسی', fa: 'Русский', ru: '中文', zh: 'EN' })[lang]}</span>
          </button>
        </div>
      </div>

      <div className="w-full max-w-[390px]">
        <div className="mb-7 text-center">
          <div className="mx-auto mb-3.5 flex h-14 w-14 items-center justify-center rounded-[20px] bg-accent/15 text-accent border border-accent/25 shadow-[0_12px_32px_rgba(10,132,255,0.2),inset_0_1px_0_rgba(255,255,255,0.28)]">
            <Shield className="h-6 w-6" />
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-ink">{t.appName}</h1>
          <p className="mt-1 text-xs text-inkMuted">
            {t.login.portal}{' '}
            <span dir="ltr" className="font-mono text-accent">
              {getBasePath() || '/'}
            </span>
          </p>
        </div>

        <Card className="p-6">
          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                {t.login.username}
              </label>
              <div className="relative">
                <User className="pointer-events-none absolute start-3 top-2.5 h-4 w-4 text-inkMuted" />
                <Input
                  type="text"
                  autoComplete="username"
                  required
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="ps-9"
                  placeholder="admin"
                />
              </div>
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                {t.login.password}
              </label>
              <div className="relative">
                <Lock className="pointer-events-none absolute start-3 top-2.5 h-4 w-4 text-inkMuted" />
                <Input
                  type="password"
                  autoComplete="current-password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="ps-9"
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
                  <KeyRound className="pointer-events-none absolute start-3 top-2.5 h-4 w-4 text-inkMuted" />
                  <Input
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    required
                    dir="ltr"
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                    className="ps-9 font-mono tracking-widest"
                    placeholder="000000"
                  />
                </div>
              </div>
            )}

            {error && (
              <div className="rounded-[14px] border border-[#ff453a]/30 bg-[#ff453a]/12 px-3.5 py-2.5 text-xs text-[#ff453a]">
                {error}
              </div>
            )}

            <Button type="submit" disabled={loading} className="w-full py-2.5">
              {loading ? t.login.verifying : requiresTotp ? t.login.verifySignIn : t.login.signIn}
            </Button>
          </form>
        </Card>

        <div className="mt-6 text-center">
          <a
            href="https://github.com/Mrzinex/MixGate"
            target="_blank"
            rel="noopener noreferrer"
            dir="ltr"
            className="inline-flex items-center gap-1.5 text-[11px] font-medium text-inkMuted transition-colors hover:text-accent"
          >
            <svg
              viewBox="0 0 24 24"
              fill="currentColor"
              aria-hidden="true"
              className="h-3.5 w-3.5 shrink-0"
            >
              <path d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0 1 12 6.844a9.59 9.59 0 0 1 2.504.337c1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.02 10.02 0 0 0 22 12.017C22 6.484 17.522 2 12 2Z" />
            </svg>
            <span>MixGate v0.4.0 · GitHub</span>
          </a>
        </div>
      </div>
    </div>
  );
}
