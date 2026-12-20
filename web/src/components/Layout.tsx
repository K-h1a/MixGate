import React, { useState } from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import {
  Activity,
  ArrowDownToLine,
  ArrowRightLeft,
  ArrowUpFromLine,
  BookOpen,
  Bot,
  GitBranch,
  Globe,
  Languages,
  LogOut,
  Menu,
  Moon,
  Network,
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

interface NavGroupDef {
  groupKey: 'overview' | 'management' | 'network' | 'administration' | 'system';
  items: NavItemDef[];
}

const navGroups: NavGroupDef[] = [
  {
    groupKey: 'overview',
    items: [{ key: 'info', to: '/', icon: Activity, end: true }],
  },
  {
    groupKey: 'management',
    items: [
      { key: 'client', to: '/clients', icon: Users, end: false },
      { key: 'inbound', to: '/inbounds', icon: ArrowDownToLine, end: false },
      { key: 'hosts', to: '/hosts', icon: Globe, end: false },
    ],
  },
  {
    groupKey: 'network',
    items: [
      { key: 'tunnels', to: '/tunnels', icon: Network, end: false },
      { key: 'nodes', to: '/nodes', icon: Server, end: false },
      { key: 'outbound', to: '/outbounds', icon: ArrowUpFromLine, end: false },
      { key: 'routing', to: '/routing', icon: GitBranch, end: false },
    ],
  },
  {
    groupKey: 'administration',
    items: [
      { key: 'admins', to: '/admins', icon: UserCog, end: false },
      { key: 'migration', to: '/migration', icon: ArrowRightLeft, end: false },
    ],
  },
  {
    groupKey: 'system',
    items: [
      { key: 'settings', to: '/settings', icon: Settings, end: false },
      { key: 'bot', to: '/bot', icon: Bot, end: false },
      { key: 'docs', to: '/api-docs', icon: BookOpen, end: false },
    ],
  },
];

export function Layout({ admin, onLogout, children }: LayoutProps) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const { lang, toggleLang, t } = useI18n();
  const { theme, toggleTheme } = useTheme();
  const location = useLocation();

  const visibleGroups = navGroups
    .map((group) => ({
      ...group,
      items: group.items.filter((item) => canAccessSection(admin, item.key)),
    }))
    .filter((group) => group.items.length > 0);

  const activeNavItem = visibleGroups
    .flatMap((g) => g.items)
    .find((item) =>
      item.end ? location.pathname === item.to : location.pathname.startsWith(item.to),
    );

  const sidebarContent = (
    <div className="flex h-full flex-col">
      <div className="flex items-center justify-between px-5 pb-3 pt-5">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-[12px] bg-accent bg-accent-lit text-white shadow-[0_6px_16px_-4px_rgba(10,132,255,0.5),inset_0_1px_0_rgba(255,255,255,0.35)]">
            <Shield className="h-4 w-4" />
          </div>
          <div>
            <div className="text-[15px] font-semibold tracking-[-0.02em] text-ink">{t.appName}</div>
            <div className="text-[11px] text-inkMuted">{t.controlPlane}</div>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setMobileOpen(false)}
          className="flex h-7 w-7 items-center justify-center rounded-full bg-subtle text-inkMuted hover:text-ink lg:hidden"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <nav className="flex-1 space-y-5 overflow-y-auto px-3 py-3">
        {visibleGroups.map((group) => (
          <div key={group.groupKey}>
            <div className="mb-1.5 px-3 text-[10px] font-semibold uppercase tracking-[0.09em] text-inkMuted">
              {t.navGroups[group.groupKey]}
            </div>
            <div className="space-y-0.5">
              {group.items.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.end}
                    onClick={() => setMobileOpen(false)}
                    className={({ isActive }) =>
                      cn(
                        'flex items-center gap-2.5 rounded-[12px] px-3 py-2 text-[13px] font-medium transition-all duration-200 ease-apple active:scale-[0.98]',
                        isActive
                          ? 'border border-accent/20 bg-accent/[0.14] text-accent shadow-[inset_0_1px_0_rgba(255,255,255,0.14),0_0_18px_-6px_var(--accent)]'
                          : 'border border-transparent text-inkSecondary hover:bg-subtle hover:text-ink',
                      )
                    }
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span className="truncate">{t.nav[item.key]}</span>
                  </NavLink>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="space-y-2 border-t border-divider p-3">
        <div className="rounded-[14px] bg-inset p-3">
          <div className="flex items-center justify-between gap-2">
            <span className="truncate text-xs font-semibold text-ink">{admin.username}</span>
            <Badge tone={admin.role === 'super_admin' ? 'sky' : 'neutral'}>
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
          className="flex w-full items-center justify-center gap-2 rounded-full border border-hairline bg-subtle px-3.5 py-2 text-xs font-medium text-inkSecondary transition-all duration-200 ease-apple hover:border-[#ff453a]/35 hover:bg-[#ff453a]/12 hover:text-[#ff453a]"
        >
          <LogOut className="h-3.5 w-3.5" />
          {t.signOut}
        </button>
        <a
          href="https://github.com/Mrzinex/MixGate"
          target="_blank"
          rel="noopener noreferrer"
          dir="ltr"
          className="flex items-center justify-center gap-1.5 rounded-full border border-hairline/70 bg-subtle/60 px-3 py-1.5 text-[11px] font-medium text-inkMuted transition-colors hover:border-accent/35 hover:text-ink"
        >
          <svg
            viewBox="0 0 24 24"
            fill="currentColor"
            aria-hidden="true"
            className="h-3.5 w-3.5 shrink-0"
          >
            <path d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0 1 12 6.844a9.59 9.59 0 0 1 2.504.337c1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.02 10.02 0 0 0 22 12.017C22 6.484 17.522 2 12 2Z" />
          </svg>
          <span>MixGate · GitHub</span>
        </a>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen w-full max-w-full overflow-x-hidden text-ink">
      <aside className="hidden w-[276px] shrink-0 p-3 lg:block">
        <div className="glass-sidebar sticky top-3 h-[calc(100vh-24px)] overflow-hidden rounded-[24px]">
          {sidebarContent}
        </div>
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-40 flex p-3 lg:hidden">
          <div
            className="backdrop-fade fixed inset-0 bg-black/45 backdrop-blur-[10px]"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="glass-sidebar sheet-slide relative z-50 w-[min(272px,calc(100vw-24px))] overflow-hidden rounded-[24px]">
            {sidebarContent}
          </aside>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col overflow-x-hidden">
        <header className="sticky top-3 z-30 mx-3 mt-3 sm:mx-6">
          <div className="glass-panel flex items-center justify-between gap-2 rounded-[20px] px-3 py-2 sm:px-4">
            <div className="flex min-w-0 items-center gap-2.5 sm:gap-3">
              <button
                type="button"
                onClick={() => setMobileOpen(true)}
                aria-label="Open menu"
                className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-subtle text-inkSecondary hover:text-ink lg:hidden"
              >
                <Menu className="h-4 w-4" />
              </button>
              <div className="truncate text-[15px] font-semibold tracking-[-0.025em] text-ink sm:text-[16px]">
                {activeNavItem ? t.nav[activeNavItem.key] : t.appName}
              </div>
            </div>

            <div className="glass-pill inline-flex shrink-0 items-center gap-1 rounded-full p-1">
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
                <span className="hidden sm:inline">{theme === 'dark' ? 'Dark' : 'Light'}</span>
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
        </header>

        <main className="mx-auto w-full min-w-0 max-w-[1440px] flex-1 p-3 pt-4 sm:p-6">{children}</main>
      </div>
    </div>
  );
}
