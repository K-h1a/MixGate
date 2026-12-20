import type { Admin } from '../types';

export type SectionKey =
  | 'info'
  | 'client'
  | 'inbound'
  | 'hosts'
  | 'tunnels'
  | 'nodes'
  | 'outbound'
  | 'routing'
  | 'admins'
  | 'migration'
  | 'settings'
  | 'bot'
  | 'docs';

export interface SectionDef {
  key: SectionKey;
  path: string;
  end?: boolean;
}

export const ALL_SECTIONS: SectionDef[] = [
  { key: 'info', path: '/', end: true },
  { key: 'client', path: '/clients' },
  { key: 'inbound', path: '/inbounds' },
  { key: 'hosts', path: '/hosts' },
  { key: 'tunnels', path: '/tunnels' },
  { key: 'nodes', path: '/nodes' },
  { key: 'outbound', path: '/outbounds' },
  { key: 'routing', path: '/routing' },
  { key: 'admins', path: '/admins' },
  { key: 'migration', path: '/migration' },
  { key: 'settings', path: '/settings' },
  { key: 'bot', path: '/bot' },
  { key: 'docs', path: '/api-docs' },
];

export function canAccessSection(admin: Admin, key: SectionKey): boolean {
  if (admin.role === 'super_admin') {
    return true;
  }
  const p = admin.permissions;
  switch (key) {
    case 'admins':
    case 'migration':
    case 'settings':
    case 'bot':
      return false;
    case 'info':
      return Boolean(p.can_view_stats);
    case 'inbound':
      return Boolean(p.can_manage_inbounds || (p.allowed_inbounds && p.allowed_inbounds.length > 0));
    case 'hosts':
      return Boolean(p.can_manage_hosts || p.can_manage_inbounds);
    case 'client':
      return Boolean(p.can_create_client || p.can_edit_client || p.can_delete_client);
    case 'tunnels':
      return Boolean(p.can_manage_nodes || p.can_view_stats);
    case 'outbound':
      return Boolean(p.can_manage_outbounds);
    case 'routing':
      return Boolean(p.can_manage_routing);
    case 'nodes':
      return Boolean(p.can_manage_nodes);
    case 'docs':
      return Boolean(p.can_view_docs);
    default:
      return false;
  }
}

export function getFirstPermittedPath(admin: Admin): string {
  for (const s of ALL_SECTIONS) {
    if (canAccessSection(admin, s.key)) {
      return s.path;
    }
  }
  return '/';
}
