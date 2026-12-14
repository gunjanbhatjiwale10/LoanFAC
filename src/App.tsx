import React, { useCallback, useEffect, useState } from 'react';
import { Plus } from 'lucide-react';
import { apiRequest, setAuthToken } from './api/client';
import type { BootstrapStatus, Lead, LoanApplication, SecuritySettings, UserAccount } from './shared/types';
import { Layout, type NavSection, type SimulationUserOption } from './components/Layout';
import { AuthScreen } from './components/AuthScreen';
import { MySecurityModal } from './components/MySecurityModal';
import { DashboardView, type DashboardData } from './components/DashboardView';
import { LeadsView } from './components/LeadsView';
import { ApplicationsListView } from './components/ApplicationsListView';
import { ApplicationWorkspace } from './components/ApplicationWorkspace';
import { FieldMobileView } from './components/FieldMobileView';
import { GovernanceView } from './components/GovernanceView';
import { SystemAdminView } from './components/SystemAdminView';

interface SessionMeResponse {
  user: UserAccount;
  securitySettings: SecuritySettings;
  simulatingFromAdmin: boolean;
  originAdminUserId?: string;
  simulationUsers: SimulationUserOption[];
  mfaEnrollmentRequired?: boolean;
}

export default function App() {
  const [authReady, setAuthReady] = useState(false);
  const [bootstrapStatus, setBootstrapStatus] = useState<BootstrapStatus | null>(null);
  const [currentUser, setCurrentUser] = useState<UserAccount | null>(null);
  const [securitySettings, setSecuritySettings] = useState<SecuritySettings | null>(null);
  const [simulatingFromAdmin, setSimulatingFromAdmin] = useState(false);
  const [originAdminUserId, setOriginAdminUserId] = useState<string | undefined>(undefined);
  const [simulationUsers, setSimulationUsers] = useState<SimulationUserOption[]>([]);
  const [showMySecurity, setShowMySecurity] = useState(false);
  const [forcedPasswordChange, setForcedPasswordChange] = useState(false);
  const [forcedMfaEnrollment, setForcedMfaEnrollment] = useState(false);

  const [activeNav, setActiveNav] = useState<NavSection>('dashboard');
  const [selectedApplicationId, setSelectedApplicationId] = useState<string | null>(null);

  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [leads, setLeads] = useState<Lead[]>([]);
  const [applications, setApplications] = useState<LoanApplication[]>([]);
  const [directoryUsers, setDirectoryUsers] = useState<UserAccount[]>([]);
  const [loadingData, setLoadingData] = useState(false);

  const refreshConfig = useCallback(async () => {
    const cfg = await apiRequest<BootstrapStatus>('/api/auth/config', { skipAuth: true });
    setBootstrapStatus(cfg);
    setSecuritySettings(cfg.securitySettings);
    return cfg;
  }, []);

  const refreshSessionMeta = useCallback(async () => {
    try {
      const me = await apiRequest<SessionMeResponse>('/api/auth/me');
      setCurrentUser(me.user);
      setSecuritySettings(me.securitySettings);
      setSimulatingFromAdmin(me.simulatingFromAdmin);
      setOriginAdminUserId(me.originAdminUserId);
      setSimulationUsers(me.simulationUsers || []);
      const mfaNeeded = Boolean(me.mfaEnrollmentRequired && !me.user.mfaEnrolled);
      setForcedMfaEnrollment(mfaNeeded);
      if (mfaNeeded) {
        setShowMySecurity(true);
      }
    } catch {
      // Handled by auth state
    }
  }, []);

  const refreshPortfolio = useCallback(async () => {
    setLoadingData(true);
    try {
      const [dashRes, leadsRes, appsRes, govRes] = await Promise.all([
        apiRequest<DashboardData>('/api/dashboard'),
        apiRequest<{ leads: Lead[] }>('/api/leads'),
        apiRequest<{ applications: LoanApplication[] }>('/api/applications'),
        apiRequest<{ users: UserAccount[] }>('/api/governance'),
      ]);
      setDashboard(dashRes);
      setLeads(leadsRes.leads);
      setApplications(appsRes.applications);
      setDirectoryUsers(govRes.users);
    } catch {
      // Session might have expired; handled by user actions
    } finally {
      setLoadingData(false);
    }
  }, []);

  // Section 21.6 & 25.1: Never auto-login into a sandbox session. Always check bootstrap/auth config first.
  useEffect(() => {
    let active = true;
    (async () => {
      try {
        await refreshConfig();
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
      refreshSessionMeta();
      if (!forcedMfaEnrollment) {
        refreshPortfolio();
      }
    }
  }, [currentUser?.id, forcedMfaEnrollment, refreshPortfolio, refreshSessionMeta]);

  const handleAuthenticated = (
    token: string,
    user: UserAccount,
    nextSettings: SecuritySettings,
    meta?: { mustChangePassword?: boolean; mfaEnrollmentRequired?: boolean }
  ) => {
    setAuthToken(token);
    setCurrentUser(user);
    setSecuritySettings(nextSettings);
    setSimulatingFromAdmin(false);
    setOriginAdminUserId(undefined);
    setSelectedApplicationId(null);
    setActiveNav(user.role === 'SYSTEM_ADMIN' ? 'admin' : 'dashboard');
    const mustChange = Boolean(meta?.mustChangePassword);
    const mustEnroll = Boolean(meta?.mfaEnrollmentRequired && !user.mfaEnrolled);
    setForcedPasswordChange(mustChange);
    setForcedMfaEnrollment(mustEnroll);
    if (mustChange || mustEnroll) {
      setShowMySecurity(true);
    }
  };

  const handleSwitchRole = async (userId: string) => {
    try {
      const res = await apiRequest<{
        token: string;
        user: UserAccount;
        simulatingFromAdmin: boolean;
        originAdminUserId?: string;
      }>('/api/auth/switch-role', {
        method: 'POST',
        body: { userId },
      });
      setAuthToken(res.token);
      setCurrentUser(res.user);
      setSimulatingFromAdmin(res.simulatingFromAdmin);
      setOriginAdminUserId(res.originAdminUserId);
      if (res.user.role !== 'SYSTEM_ADMIN' && res.user.role !== 'AUDITOR' && activeNav === 'admin') {
        setActiveNav('dashboard');
      }
    } catch {
      // Blocked unless Local Test Role Simulation is explicitly enabled in non-prod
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
    setSimulatingFromAdmin(false);
    setOriginAdminUserId(undefined);
    setSimulationUsers([]);
    setSelectedApplicationId(null);
    setShowMySecurity(false);
    setForcedPasswordChange(false);
    setForcedMfaEnrollment(false);
    await refreshConfig();
  };

  const openApplication = (id: string) => {
    setSelectedApplicationId(id);
    setActiveNav('applications');
  };

  if (!authReady || !bootstrapStatus) {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center text-sm text-slate-600">
        Loading LoanFAC Loan Origination System...
      </div>
    );
  }

  if (!currentUser || !securitySettings) {
    return (
      <AuthScreen
        bootstrapStatus={bootstrapStatus}
        onAuthenticated={handleAuthenticated}
        onBootstrapCompleted={async () => {
          await refreshConfig();
        }}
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
    if (activeNav === 'admin') return ['LoanFAC LOS', 'System Administration'];
    return ['LoanFAC LOS', 'Policies & Governance'];
  })();

  const topActions =
    currentUser.role !== 'AUDITOR' && activeNav !== 'leads' && activeNav !== 'admin' && !selectedApplicationId ? (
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
    <>
      <Layout
        activeNav={activeNav}
        onNavigate={(nav) => {
          setActiveNav(nav);
          if (nav !== 'applications') setSelectedApplicationId(null);
        }}
        breadcrumbs={breadcrumbs}
        topActions={topActions}
        currentUser={currentUser}
        allowTestRoleSimulation={securitySettings.allowTestRoleSimulation}
        simulatingFromAdmin={simulatingFromAdmin}
        originAdminUserId={originAdminUserId}
        simulationUsers={simulationUsers}
        onSwitchRole={handleSwitchRole}
        onOpenMySecurity={() => {
          setForcedPasswordChange(false);
          setShowMySecurity(true);
        }}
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
            users={directoryUsers}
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
            onNavigateAdmin={() => setActiveNav('admin')}
            onGovernanceChanged={async () => {
              await refreshConfig();
              await refreshPortfolio();
            }}
          />
        )}

        {activeNav === 'admin' && (currentUser.role === 'SYSTEM_ADMIN' || currentUser.role === 'AUDITOR') && (
          <SystemAdminView
            currentUser={currentUser}
            onAdminStateChanged={async () => {
              await refreshConfig();
              await refreshSessionMeta();
              await refreshPortfolio();
            }}
          />
        )}
      </Layout>

      {showMySecurity && (
        <MySecurityModal
          currentUser={currentUser}
          securitySettings={securitySettings}
          forcedPasswordChange={forcedPasswordChange}
          forcedMfaEnrollment={forcedMfaEnrollment}
          onUserUpdated={(updatedUser) => {
            setCurrentUser(updatedUser);
            const stillMustChange = Boolean(updatedUser.mustChangePassword && forcedPasswordChange);
            const stillMustEnroll = Boolean(forcedMfaEnrollment && !updatedUser.mfaEnrolled);
            if (!stillMustChange) setForcedPasswordChange(false);
            if (!stillMustEnroll && forcedMfaEnrollment) {
              setForcedMfaEnrollment(false);
            }
            if (!stillMustChange && !stillMustEnroll && (forcedPasswordChange || forcedMfaEnrollment)) {
              setShowMySecurity(false);
            }
          }}
          onClose={() => {
            if (!forcedPasswordChange && !(forcedMfaEnrollment && !currentUser.mfaEnrolled)) {
              setShowMySecurity(false);
            }
          }}
        />
      )}
    </>
  );
}
