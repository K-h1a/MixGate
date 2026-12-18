import React, { useState } from 'react';
import { NavLink } from 'react-router-dom';
import {
  Activity,
  ArrowDownToLine,
  ArrowRightLeft,
  ArrowUpFromLine,
  BookOpen,
  GitBranch,
  Globe,
  Languages,
  LogOut,
  Menu,
  Moon,
  Server,
  Settings,
  Shield,
  Sun,
  Users,
  UserCog,
  X,
} from 'lucide-react';
import type { Admin } from '../types';
import { useI18n } from '../i18n/I18nContext';
import { useTheme } from '../theme/ThemeContext';
import { canAccessSection, type SectionKey } from '../lib/permissions';
import { cn } from '../lib/utils';
import { Badge } from './ui/Primitives';

interface LayoutProps {
  admin: Admin;
  onLogout: () => void;
  children: React.ReactNode;
}

interface NavItemDef {
  key: SectionKey;
  to: string;
  icon: React.ComponentType<{ className?: string }>;
  end: boolean;
}

const navItems: NavItemDef[] = [
  { key: 'info', to: '/', icon: Activity, end: true },
  { key: 'inbound', to: '/inbounds', icon: ArrowDownToLine, end: false },
  { key: 'hosts', to: '/hosts', icon: Globe, end: false },
  { key: 'client', to: '/clients', icon: Users, end: false },
  { key: 'admins', to: '/admins', icon: UserCog, end: false },
  { key: 'outbound', to: '/outbounds', icon: ArrowUpFromLine, end: false },
  { key: 'routing', to: '/routing', icon: GitBranch, end: false },
  { key: 'nodes', to: '/nodes', icon: Server, end: false },
  { key: 'migration', to: '/migration', icon: ArrowRightLeft, end: false },
  { key: 'settings', to: '/settings', icon: Settings, end: false },
  { key: 'docs', to: '/api-docs', icon: BookOpen, end: false },
];

export function Layout({ admin, onLogout, children }: LayoutProps) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const { lang, toggleLang, t } = useI18n();
  const { theme, toggleTheme } = useTheme();

  const visibleNavItems = navItems.filter((item) => canAccessSection(admin, item.key));

  const sidebarContent = (
    <div className="flex h-full flex-col">
      <div className="flex items-center justify-between border-b border-hairline px-4 py-3.5">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-md border border-emerald-500/25 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400">
            <Shield className="h-4 w-4" />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight text-ink">{t.appName}</div>
            <div className="text-[11px] text-inkMuted">{t.controlPlane}</div>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setMobileOpen(false)}
          className="rounded-md p-1 text-inkMuted hover:bg-subtle hover:text-ink lg:hidden"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <nav className="flex-1 space-y-0.5 overflow-y-auto px-2.5 py-3">
        {visibleNavItems.map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              onClick={() => setMobileOpen(false)}
              className={({ isActive }) =>
                cn(
                  'flex items-center justify-between rounded-md px-2.5 py-2 text-[13px] font-medium transition-colors',
                  isActive
                    ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-500/20'
                    : 'text-inkMuted hover:bg-subtle hover:text-ink border border-transparent',
                )
              }
            >
              <span className="flex items-center gap-2.5">
                <Icon className="h-4 w-4 shrink-0" />
                <span>{t.nav[item.key]}</span>
              </span>
            </NavLink>
          );
        })}
      </nav>

      <div className="border-t border-hairline p-3">
        <div className="mb-2.5 rounded-md border border-hairline bg-subtle p-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="truncate text-xs font-semibold text-ink">{admin.username}</span>
            <Badge tone={admin.role === 'super_admin' ? 'emerald' : 'neutral'}>
              {admin.role === 'super_admin' ? t.superShort : t.reseller}
            </Badge>
          </div>
          <div dir="ltr" className="mt-1 truncate font-mono text-[11px] text-inkMuted">
            {admin.custom_path}
          </div>
        </div>
        <button
          type="button"
          onClick={onLogout}
          className="flex w-full items-center justify-center gap-2 rounded-md border border-hairline bg-surface px-3 py-1.5 text-xs font-medium text-inkSecondary transition-colors hover:border-rose-500/35 hover:bg-rose-500/10 hover:text-rose-600 dark:hover:text-rose-400"
        >
          <LogOut className="h-3.5 w-3.5" />
          {t.signOut}
        </button>
        <a
          href="https://github.com/Mrzinex/MixGate"
          target="_blank"
          rel="noopener noreferrer"
          dir="ltr"
          className="mt-2.5 flex items-center justify-center gap-1.5 rounded-md border border-hairline/70 bg-subtle/70 px-2.5 py-1.5 text-[11px] font-medium text-inkMuted transition-colors hover:border-emerald-500/35 hover:text-ink"
        >
          <svg
            viewBox="0 0 24 24"
            fill="currentColor"
            aria-hidden="true"
            className="h-3.5 w-3.5 shrink-0"
          >
            <path d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0 1 12 6.844a9.59 9.59 0 0 1 2.504.337c1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.02 10.02 0 0 0 22 12.017C22 6.484 17.522 2 12 2Z" />
          </svg>
          <span>MixGate v0.3.0 · Open Source</span>
        </a>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-canvas text-ink">
      <aside className="hidden w-60 shrink-0 border-e border-hairline bg-panel lg:block">
        <div className="sticky top-0 h-screen">{sidebarContent}</div>
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/60 backdrop-blur-[2px]"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative z-50 w-60 border-e border-hairline bg-panel">
            {sidebarContent}
          </aside>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex items-center justify-between border-b border-hairline bg-panel/90 px-4 py-2.5 backdrop-blur-sm">
          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="rounded-md p-1.5 text-inkSecondary hover:bg-subtle lg:hidden"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="text-sm font-semibold text-ink lg:hidden">{t.appName}</div>
          </div>

          <div className="flex items-center gap-2">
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
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 p-4 sm:p-6">{children}</main>
      </div>
    </div>
  );
}
