import React, { useCallback, useEffect, useState } from 'react';
import { Plus } from 'lucide-react';
import { apiRequest, setAuthToken } from './api/client';
import type { Lead, LoanApplication, UserAccount } from './shared/types';
import { Layout, type NavSection } from './components/Layout';
import { AuthScreen } from './components/AuthScreen';
import { DashboardView, type DashboardData } from './components/DashboardView';
import { LeadsView } from './components/LeadsView';
import { ApplicationsListView } from './components/ApplicationsListView';
import { ApplicationWorkspace } from './components/ApplicationWorkspace';
import { FieldMobileView } from './components/FieldMobileView';
import { GovernanceView } from './components/GovernanceView';

interface AuthConfigResponse {
  passcodeEnforced: boolean;
  users: {
    id: string;
    name: string;
    email: string;
    role: UserAccount['role'];
    branch: string;
    region: string;
    status: string;
    mfaEnabled: boolean;
  }[];
}

export default function App() {
  const [authReady, setAuthReady] = useState(false);
  const [authConfig, setAuthConfig] = useState<AuthConfigResponse | null>(null);
  const [currentUser, setCurrentUser] = useState<UserAccount | null>(null);
  const [activeNav, setActiveNav] = useState<NavSection>('dashboard');
  const [selectedApplicationId, setSelectedApplicationId] = useState<string | null>(null);

  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [leads, setLeads] = useState<Lead[]>([]);
  const [applications, setApplications] = useState<LoanApplication[]>([]);
  const [loadingData, setLoadingData] = useState(false);

  const refreshConfig = useCallback(async () => {
    const cfg = await apiRequest<AuthConfigResponse>('/api/auth/config', { skipAuth: true });
    setAuthConfig(cfg);
    return cfg;
  }, []);

  const refreshPortfolio = useCallback(async () => {
    setLoadingData(true);
    try {
      const [dashRes, leadsRes, appsRes] = await Promise.all([
        apiRequest<DashboardData>('/api/dashboard'),
        apiRequest<{ leads: Lead[] }>('/api/leads'),
        apiRequest<{ applications: LoanApplication[] }>('/api/applications'),
      ]);
      setDashboard(dashRes);
      setLeads(leadsRes.leads);
      setApplications(appsRes.applications);
    } catch {
      // Session might have expired; handled by user actions
    } finally {
      setLoadingData(false);
    }
  }, []);

  // Bootstrap authentication session
  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const cfg = await refreshConfig();
        if (!active) return;
        if (!cfg.passcodeEnforced) {
          const sess = await apiRequest<{ token: string; user: UserAccount }>(
            '/api/auth/sandbox-session',
            { method: 'POST', body: { userId: 'USR-CRED-01' }, skipAuth: true }
          );
          if (!active) return;
          setAuthToken(sess.token);
          setCurrentUser(sess.user);
        }
      } finally {
        if (active) setAuthReady(true);
      }
    })();
    return () => {
      active = false;
    };
  }, [refreshConfig]);

  useEffect(() => {
    if (currentUser) {
      refreshPortfolio();
    }
  }, [currentUser, refreshPortfolio]);

  const handleAuthenticated = (token: string, user: UserAccount) => {
    setAuthToken(token);
    setCurrentUser(user);
    setSelectedApplicationId(null);
    setActiveNav('dashboard');
  };

  const handleSwitchRole = async (userId: string) => {
    try {
      const res = await apiRequest<{ token: string; user: UserAccount }>('/api/auth/switch-role', {
        method: 'POST',
        body: { userId },
      });
      setAuthToken(res.token);
      setCurrentUser(res.user);
      await refreshConfig();
    } catch {
      // Ignore if target account locked/inactive
    }
  };

  const handleLogout = async () => {
    try {
      await apiRequest('/api/auth/logout', { method: 'POST' });
    } catch {
      // ignore
    }
    setAuthToken(null);
    setCurrentUser(null);
    setSelectedApplicationId(null);
    await refreshConfig();
  };

  const openApplication = (id: string) => {
    setSelectedApplicationId(id);
    setActiveNav('applications');
  };

  if (!authReady || !authConfig) {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center text-sm text-slate-600">
        Loading LoanFAC Loan Origination System...
      </div>
    );
  }

  if (!currentUser) {
    return (
      <AuthScreen
        availableUsers={authConfig.users}
        passcodeEnforced={authConfig.passcodeEnforced}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  const breadcrumbs = (() => {
    if (activeNav === 'dashboard') return ['LoanFAC LOS', 'MIS Dashboard'];
    if (activeNav === 'leads') return ['LoanFAC LOS', 'Leads & Sourcing'];
    if (activeNav === 'applications') {
      return selectedApplicationId
        ? ['LoanFAC LOS', 'Loan Applications', selectedApplicationId]
        : ['LoanFAC LOS', 'Loan Applications'];
    }
    if (activeNav === 'field_sync') return ['LoanFAC LOS', 'Field Offline Sync'];
    return ['LoanFAC LOS', 'Governance & Audit'];
  })();

  const topActions =
    currentUser.role !== 'AUDITOR' && activeNav !== 'leads' && !selectedApplicationId ? (
      <button
        type="button"
        onClick={() => {
          setSelectedApplicationId(null);
          setActiveNav('leads');
        }}
        className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap shrink-0"
      >
        <Plus className="w-3.5 h-3.5" />
        <span>New Lead / Origination</span>
      </button>
    ) : null;

  return (
    <Layout
      activeNav={activeNav}
      onNavigate={(nav) => {
        setActiveNav(nav);
        if (nav !== 'applications') setSelectedApplicationId(null);
      }}
      breadcrumbs={breadcrumbs}
      topActions={topActions}
      currentUser={currentUser}
      allUsers={authConfig.users}
      passcodeEnforced={authConfig.passcodeEnforced}
      onSwitchRole={handleSwitchRole}
      onLogout={handleLogout}
    >
      {activeNav === 'dashboard' && (
        <DashboardView
          data={dashboard}
          loading={loadingData}
          currentUser={currentUser}
          onOpenApplication={openApplication}
          onNavigateGovernance={() => setActiveNav('governance')}
        />
      )}

      {activeNav === 'leads' && (
        <LeadsView
          leads={leads}
          users={authConfig.users}
          currentUser={currentUser}
          onRefresh={refreshPortfolio}
          onOpenApplication={openApplication}
        />
      )}

      {activeNav === 'applications' &&
        (selectedApplicationId ? (
          <ApplicationWorkspace
            applicationId={selectedApplicationId}
            currentUser={currentUser}
            onBack={() => setSelectedApplicationId(null)}
            onPortfolioChanged={refreshPortfolio}
          />
        ) : (
          <ApplicationsListView
            applications={applications}
            onOpenApplication={openApplication}
          />
        ))}

      {activeNav === 'field_sync' && (
        <FieldMobileView
          applications={applications}
          currentUser={currentUser}
          onSynced={refreshPortfolio}
          onOpenApplication={openApplication}
        />
      )}

      {activeNav === 'governance' && (
        <GovernanceView
          currentUser={currentUser}
          onGovernanceChanged={async () => {
            await refreshConfig();
            await refreshPortfolio();
          }}
        />
      )}
    </Layout>
  );
}
