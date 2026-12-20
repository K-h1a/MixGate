import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from './lib/api';
import { getBasePath } from './lib/basePath';
import { useI18n } from './i18n/I18nContext';
import { canAccessSection, getFirstPermittedPath, type SectionKey } from './lib/permissions';
import type { Admin } from './types';
import { Layout } from './components/Layout';
import { ToastHost } from './components/ui/ToastHost';
import { LoginPage } from './pages/LoginPage';
import { InfoPage } from './pages/InfoPage';
import { NodesPage } from './pages/NodesPage';
import { TunnelsPage } from './pages/TunnelsPage';
import { InboundsPage } from './pages/InboundsPage';
import { HostsPage } from './pages/HostsPage';
import { ClientsPage } from './pages/ClientsPage';
import { AdminsPage } from './pages/AdminsPage';
import { OutboundsPage } from './pages/OutboundsPage';
import { RoutingPage } from './pages/RoutingPage';
import { MigrationPage } from './pages/MigrationPage';
import { SettingsPage } from './pages/SettingsPage';
import { BotPage } from './pages/BotPage';
import { ApiDocsPage } from './pages/ApiDocsPage';

function PermissionGuard({
  admin,
  section,
  children,
}: {
  admin: Admin;
  section: SectionKey;
  children: React.ReactElement;
}) {
  if (!canAccessSection(admin, section)) {
    return <Navigate to={getFirstPermittedPath(admin)} replace />;
  }
  return children;
}

export function App() {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const meQuery = useQuery({
    queryKey: ['me'],
    queryFn: api.me,
    retry: false,
  });

  const handleLogout = async () => {
    try {
      await api.logout();
    } finally {
      queryClient.clear();
      queryClient.invalidateQueries({ queryKey: ['me'] });
    }
  };

  if (meQuery.isLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-canvas text-sm text-inkMuted">
        {t.loading}
      </div>
    );
  }

  const currentAdmin = meQuery.data?.admin ?? null;

  return (
    <BrowserRouter basename={getBasePath() || '/'}>
      {!currentAdmin ? (
        <LoginPage
          onSuccess={() => {
            queryClient.invalidateQueries({ queryKey: ['me'] });
          }}
        />
      ) : (
        <Layout admin={currentAdmin} onLogout={handleLogout}>
          <Routes>
            <Route
              path="/"
              element={
                <PermissionGuard admin={currentAdmin} section="info">
                  <InfoPage currentAdmin={currentAdmin} />
                </PermissionGuard>
              }
            />
            <Route
              path="/inbounds"
              element={
                <PermissionGuard admin={currentAdmin} section="inbound">
                  <InboundsPage currentAdmin={currentAdmin} />
                </PermissionGuard>
              }
            />
            <Route
              path="/hosts"
              element={
                <PermissionGuard admin={currentAdmin} section="hosts">
                  <HostsPage currentAdmin={currentAdmin} />
                </PermissionGuard>
              }
            />
            <Route
              path="/clients"
              element={
                <PermissionGuard admin={currentAdmin} section="client">
                  <ClientsPage currentAdmin={currentAdmin} />
                </PermissionGuard>
              }
            />
            <Route
              path="/admins"
              element={
                <PermissionGuard admin={currentAdmin} section="admins">
                  <AdminsPage currentAdmin={currentAdmin} />
                </PermissionGuard>
              }
            />
            <Route
              path="/outbounds"
              element={
                <PermissionGuard admin={currentAdmin} section="outbound">
                  <OutboundsPage currentAdmin={currentAdmin} />
                </PermissionGuard>
              }
            />
            <Route
              path="/routing"
              element={
                <PermissionGuard admin={currentAdmin} section="routing">
                  <RoutingPage currentAdmin={currentAdmin} />
                </PermissionGuard>
              }
            />
            <Route
              path="/tunnels"
              element={
                <PermissionGuard admin={currentAdmin} section="tunnels">
                  <TunnelsPage />
                </PermissionGuard>
              }
            />
            <Route
              path="/nodes"
              element={
                <PermissionGuard admin={currentAdmin} section="nodes">
                  <NodesPage />
                </PermissionGuard>
              }
            />
            <Route
              path="/migration"
              element={
                <PermissionGuard admin={currentAdmin} section="migration">
                  <MigrationPage />
                </PermissionGuard>
              }
            />
            <Route
              path="/settings"
              element={
                <PermissionGuard admin={currentAdmin} section="settings">
                  <SettingsPage
                    currentAdmin={currentAdmin}
                    onAdminUpdated={() => queryClient.invalidateQueries({ queryKey: ['me'] })}
                  />
                </PermissionGuard>
              }
            />
            <Route
              path="/bot"
              element={
                <PermissionGuard admin={currentAdmin} section="bot">
                  <BotPage />
                </PermissionGuard>
              }
            />
            <Route
              path="/api-docs"
              element={
                <PermissionGuard admin={currentAdmin} section="docs">
                  <ApiDocsPage />
                </PermissionGuard>
              }
            />
            <Route path="*" element={<Navigate to={getFirstPermittedPath(currentAdmin)} replace />} />
          </Routes>
        </Layout>
      )}
      <ToastHost />
    </BrowserRouter>
  );
}

export default App;
