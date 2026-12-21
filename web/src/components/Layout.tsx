import React, { useEffect, useMemo, useRef, useState } from 'react';
import { NavLink, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity,
  ArrowDownToLine,
  ArrowRightLeft,
  ArrowUpFromLine,
  BookOpen,
  Bot,
  CornerDownLeft,
  GitBranch,
  Globe,
  LogOut,
  Menu,
  Moon,
  Network,
  Search,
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

function NavSearch({
  items,
  onClose,
}: {
  items: { to: string; label: string; icon: React.ComponentType<{ className?: string }> }[];
  onClose: () => void;
}) {
  const { t } = useI18n();
  const navigate = useNavigate();
  const [query, setQuery] = useState('');
  const [cursor, setCursor] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    inputRef.current?.focus();
  }, []);

  const results = useMemo(() => {
    const q = query.trim().toLowerCase();
    return q ? items.filter((i) => i.label.toLowerCase().includes(q)) : items;
  }, [items, query]);

  const go = (to: string) => {
    navigate(to);
    onClose();
  };

  return (
    <div
      className="backdrop-fade fixed inset-0 z-[60] flex items-start justify-center bg-[var(--overlay)] p-3 pt-[12vh]"
      onClick={onClose}
    >
      <div
        className="glass-modal w-full max-w-md overflow-hidden rounded-xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2 border-b border-hairline px-3">
          <Search className="h-4 w-4 shrink-0 text-inkMuted" />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setCursor(0);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Escape') onClose();
              if (e.key === 'ArrowDown') {
                e.preventDefault();
                setCursor((c) => Math.min(c + 1, results.length - 1));
              }
              if (e.key === 'ArrowUp') {
                e.preventDefault();
                setCursor((c) => Math.max(c - 1, 0));
              }
              if (e.key === 'Enter' && results[cursor]) go(results[cursor].to);
            }}
            placeholder={t.search}
            className="h-11 w-full bg-transparent text-[13px] text-ink placeholder:text-inkMuted focus:outline-none"
          />
        </div>
        <div className="max-h-72 overflow-y-auto p-1.5">
          {results.map((item, idx) => {
            const Icon = item.icon;
            return (
              <button
                key={item.to}
                type="button"
                onMouseEnter={() => setCursor(idx)}
                onClick={() => go(item.to)}
                className={cn(
                  'flex h-9 w-full items-center gap-2.5 rounded-lg px-2.5 text-start text-[13px] text-inkSecondary',
                  idx === cursor && 'bg-subtle text-ink',
                )}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span className="flex-1 truncate">{item.label}</span>
                {idx === cursor && <CornerDownLeft className="h-3.5 w-3.5 text-inkMuted" />}
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
}

export function Layout({ admin, onLogout, children }: LayoutProps) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const { lang, toggleLang, t } = useI18n();
  const { theme, toggleTheme } = useTheme();
  const location = useLocation();

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setSearchOpen(true);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname]);

  const visibleGroups = navGroups
    .map((group) => ({
      ...group,
      items: group.items.filter((item) => canAccessSection(admin, item.key)),
    }))
    .filter((group) => group.items.length > 0);

  const flatItems = visibleGroups.flatMap((g) => g.items);

  const activeNavItem = flatItems.find((item) =>
    item.end ? location.pathname === item.to : location.pathname.startsWith(item.to),
  );

  const searchItems = flatItems.map((item) => ({
    to: item.to,
    label: t.nav[item.key],
    icon: item.icon,
  }));

  const sidebarContent = (
    <div className="flex h-full flex-col">
      <div className="flex h-14 shrink-0 items-center justify-between border-b border-hairline px-4">
        <div className="flex items-center gap-2.5">
          <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-accent text-accentFg">
            <Shield className="h-4 w-4" />
          </div>
          <span className="text-sm font-semibold text-ink">{t.appName}</span>
        </div>
        <button
          type="button"
          onClick={() => setMobileOpen(false)}
          className="flex h-7 w-7 items-center justify-center rounded-lg text-inkMuted hover:bg-subtle hover:text-ink lg:hidden"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <nav className="flex-1 space-y-4 overflow-y-auto px-2.5 py-3">
        {visibleGroups.map((group) => (
          <div key={group.groupKey}>
            <div className="mb-1 px-2.5 text-[11px] font-medium uppercase tracking-wider text-inkMuted">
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
                        'relative flex h-[34px] items-center gap-2.5 rounded-lg px-2.5 text-[13px] font-medium transition-colors duration-150',
                        isActive
                          ? 'bg-subtle text-ink'
                          : 'text-inkSecondary hover:bg-subtle/60 hover:text-ink',
                      )
                    }
                  >
                    {({ isActive }) => (
                      <>
                        {isActive && (
                          <span className="absolute inset-y-1.5 start-0 w-0.5 rounded-full bg-accent" />
                        )}
                        <Icon className={cn('h-4 w-4 shrink-0', isActive ? 'text-accent' : 'text-inkMuted')} />
                        <span className="truncate">{t.nav[item.key]}</span>
                      </>
                    )}
                  </NavLink>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="shrink-0 border-t border-hairline p-3">
        <div className="flex items-center gap-2">
          <div className="min-w-0 flex-1">
            <div className="truncate text-xs font-medium text-ink">{admin.username}</div>
            <div className="text-[11px] text-inkMuted">
              {admin.role === 'super_admin' ? t.superShort : t.reseller}
            </div>
          </div>
          <a
            href="https://github.com/Mrzinex/MixGate"
            target="_blank"
            rel="noopener noreferrer"
            aria-label="GitHub"
            className="flex h-8 w-8 items-center justify-center rounded-lg text-inkMuted transition-colors hover:bg-subtle hover:text-ink"
          >
            <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" className="h-4 w-4 shrink-0">
              <path d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0 1 12 6.844a9.59 9.59 0 0 1 2.504.337c1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.02 10.02 0 0 0 22 12.017C22 6.484 17.522 2 12 2Z" />
            </svg>
          </a>
          <button
            type="button"
            onClick={onLogout}
            aria-label={t.signOut}
            title={t.signOut}
            className="flex h-8 w-8 items-center justify-center rounded-lg text-inkMuted transition-colors hover:bg-bad/10 hover:text-bad"
          >
            <LogOut className="h-4 w-4" />
          </button>
        </div>
      </div>
    </div>
  );

  const utilityBtn =
    'inline-flex h-8 items-center justify-center gap-1.5 rounded-lg border border-hairline bg-surface px-2.5 text-xs font-medium text-inkSecondary transition-colors hover:border-hairlineHover hover:bg-subtle hover:text-ink';

  return (
    <div className="flex min-h-dvh w-full max-w-full overflow-x-clip text-ink">
      <aside className="hidden border-e border-hairline bg-sidebar lg:sticky lg:top-0 lg:flex lg:h-dvh lg:w-[232px] lg:shrink-0 lg:flex-col lg:overflow-hidden">
        {sidebarContent}
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div className="backdrop-fade fixed inset-0 bg-[var(--overlay)]" onClick={() => setMobileOpen(false)} />
          <aside className="sheet-slide relative z-50 h-full w-[min(260px,calc(100vw-48px))] border-e border-hairline bg-sidebar">
            {sidebarContent}
          </aside>
        </div>
      )}

      <div className="flex min-h-dvh min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 shrink-0 items-center justify-between gap-2 border-b border-hairline bg-sidebar px-3 sm:px-6">
          <div className="flex min-w-0 items-center gap-2">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open menu"
              className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg text-inkSecondary hover:bg-subtle hover:text-ink lg:hidden"
            >
              <Menu className="h-4 w-4" />
            </button>
            <h1 className="truncate text-sm font-semibold text-ink">
              {activeNavItem ? t.nav[activeNavItem.key] : t.appName}
            </h1>
          </div>

          <div className="flex shrink-0 items-center gap-1.5">
            <button
              type="button"
              onClick={() => setSearchOpen(true)}
              aria-label={t.search}
              className={cn(utilityBtn, 'sm:w-44 sm:justify-start sm:text-inkMuted')}
            >
              <Search className="h-3.5 w-3.5" />
              <span className="hidden flex-1 text-start sm:inline">{t.search}</span>
              <kbd className="hidden rounded border border-hairline px-1 font-mono text-[10px] sm:inline">⌘K</kbd>
            </button>
            <button
              type="button"
              onClick={toggleTheme}
              title={theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
              aria-label={theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
              className={cn(utilityBtn, 'w-8 px-0')}
            >
              {theme === 'dark' ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
            </button>
            <button type="button" onClick={toggleLang} className={cn(utilityBtn, 'min-w-[44px]')}>
              {lang === 'en' ? 'فا' : 'EN'}
            </button>
          </div>
        </header>

        <main className="mx-auto w-full min-w-0 max-w-[1440px] flex-1 p-3 sm:p-6">{children}</main>
      </div>

      {searchOpen && <NavSearch items={searchItems} onClose={() => setSearchOpen(false)} />}
    </div>
  );
}
