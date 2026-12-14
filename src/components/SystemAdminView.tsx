import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Copy,
  Database,
  Download,
  Edit3,
  KeyRound,
  Lock,
  RefreshCw,
  RotateCcw,
  Save,
  Search,
  ShieldAlert,
  Upload,
  UserPlus,
  X,
} from 'lucide-react';
import { apiRequest, downloadLogicalBackup } from '../api/client';
import {
  ALL_LOAN_PRODUCTS,
  LOAN_PRODUCT_LABELS,
  USER_ROLE_LABELS,
  type AuthenticationEvent,
  type EmploymentStatus,
  type LoanProduct,
  type ReleaseGateItem,
  type SecuritySettings,
  type UserAccount,
  type UserAccountStatus,
  type UserRole,
  type ZeroCostToolItem,
} from '../shared/types';

interface SystemAdminViewProps {
  currentUser: UserAccount;
  onAdminStateChanged: () => Promise<void>;
}

type AdminTab = 'USERS' | 'SECURITY_SETTINGS' | 'AUTH_AUDIT' | 'ZERO_COST_BASELINE';

interface BaselineResponse {
  dbEngine: 'postgres' | 'sqlite';
  environmentMode: 'LOCAL_ZERO_COST_DEV';
  costRegister: ZeroCostToolItem[];
  releaseGates: ReleaseGateItem[];
  bootstrapMetadata?: {
    completed: boolean;
    completedAt: string;
    adminUserId: string;
    bootstrapSecretUsed: boolean;
  };
  backupProcedures: {
    postgresBackup: string;
    postgresRestore: string;
    sqliteBackup: string;
    sqliteRestore: string;
    warning: string;
  };
}

const ALL_ROLES = Object.keys(USER_ROLE_LABELS) as UserRole[];

export const SystemAdminView: React.FC<SystemAdminViewProps> = ({
  currentUser,
  onAdminStateChanged,
}) => {
  const [tab, setTab] = useState<AdminTab>('USERS');
  const [users, setUsers] = useState<UserAccount[]>([]);
  const [userSearch, setUserSearch] = useState('');
  const [settings, setSettings] = useState<SecuritySettings | null>(null);
  const [isProduction, setIsProduction] = useState(false);
  const [totpKeyConfigured, setTotpKeyConfigured] = useState(false);
  const [authEvents, setAuthEvents] = useState<AuthenticationEvent[]>([]);
  const [authSearch, setAuthSearch] = useState('');
  const [baseline, setBaseline] = useState<BaselineResponse | null>(null);

  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  // Create User Modal State
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [newUserId, setNewUserId] = useState('');
  const [newName, setNewName] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [newEmployeeId, setNewEmployeeId] = useState('');
  const [newPhone, setNewPhone] = useState('');
  const [newEmploymentStatus, setNewEmploymentStatus] = useState<EmploymentStatus>('ACTIVE_EMPLOYEE');
  const [newRole, setNewRole] = useState<UserRole>('CREDIT_MANAGER');
  const [newBranch, setNewBranch] = useState('Mumbai West');
  const [newLocation, setNewLocation] = useState('Mumbai');
  const [newRegion, setNewRegion] = useState('West');
  const [newBusinessUnit, setNewBusinessUnit] = useState('Credit Risk & Underwriting');
  const [newReportingManager, setNewReportingManager] = useState('');
  const [newApprovalLimit, setNewApprovalLimit] = useState('100');
  const [newProducts, setNewProducts] = useState<LoanProduct[]>([...ALL_LOAN_PRODUCTS]);
  const [newInitialPassword, setNewInitialPassword] = useState('');
  const [newMustChangePassword, setNewMustChangePassword] = useState(true);
  const [createReauthPassword, setCreateReauthPassword] = useState('');

  // Edit User Modal State
  const [editUser, setEditUser] = useState<UserAccount | null>(null);
  const [editReauthPassword, setEditReauthPassword] = useState('');

  // Password Reset Modal State
  const [resetTarget, setResetTarget] = useState<UserAccount | null>(null);
  const [resetReauthPassword, setResetReauthPassword] = useState('');
  const [issuedReset, setIssuedReset] = useState<{
    userId: string;
    email: string;
    resetToken: string;
    expiresAt: string;
    expiryMinutes: number;
    deliveryChannel?: string;
    localOnlyNotice?: string;
  } | null>(null);
  const [copiedResetToken, setCopiedResetToken] = useState(false);

  // Security Settings re-auth
  const [settingsReauthPassword, setSettingsReauthPassword] = useState('');

  // Backup / Restore / Synthetic Reset
  const [backupResult, setBackupResult] = useState<string | null>(null);
  const [restoreResult, setRestoreResult] = useState<string | null>(null);
  const [restoreReauthPassword, setRestoreReauthPassword] = useState('');
  const [syntheticReauthPassword, setSyntheticReauthPassword] = useState('');

  const isAdmin = currentUser.role === 'SYSTEM_ADMIN';

  const loadUsersAndSettings = useCallback(async () => {
    setLoading(true);
    try {
      const [usersRes, secRes, baseRes] = await Promise.all([
        apiRequest<{ users: UserAccount[] }>('/api/iam/users'),
        apiRequest<{
          settings: SecuritySettings;
          isProduction: boolean;
          releaseBuild?: boolean;
          totpEncryptionKeyConfigured?: boolean;
        }>('/api/iam/security-settings'),
        apiRequest<BaselineResponse>('/api/admin/baseline'),
      ]);
      setUsers(usersRes.users);
      setSettings(secRes.settings);
      setIsProduction(Boolean(secRes.releaseBuild ?? secRes.isProduction));
      setTotpKeyConfigured(Boolean(secRes.totpEncryptionKeyConfigured));
      setBaseline(baseRes);
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Failed to load IAM administration data.' });
    } finally {
      setLoading(false);
    }
  }, []);

  const loadAuthEvents = useCallback(async () => {
    try {
      const res = await apiRequest<{ events: AuthenticationEvent[] }>('/api/iam/auth-events');
      setAuthEvents(res.events);
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Failed to load security audit events.' });
    }
  }, []);

  useEffect(() => {
    loadUsersAndSettings();
  }, [loadUsersAndSettings]);

  useEffect(() => {
    if (tab === 'AUTH_AUDIT') {
      loadAuthEvents();
    }
  }, [tab, loadAuthEvents]);

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    setBusy('CREATE_USER');
    try {
      await apiRequest('/api/iam/users', {
        method: 'POST',
        body: {
          id: newUserId.trim().toUpperCase(),
          name: newName.trim(),
          email: newEmail.trim().toLowerCase(),
          employeeId: newEmployeeId.trim() || undefined,
          phone: newPhone.trim() || undefined,
          employmentStatus: newEmploymentStatus,
          role: newRole,
          branch: newBranch.trim(),
          location: newLocation.trim() || undefined,
          region: newRegion.trim(),
          businessUnit: newBusinessUnit.trim() || undefined,
          reportingManager: newReportingManager.trim() || undefined,
          approvalLimitLakhs: Number(newApprovalLimit || 0),
          products: newProducts,
          initialPassword: newInitialPassword,
          mustChangePassword: newMustChangePassword,
          reauthPassword: newRole === 'SYSTEM_ADMIN' ? createReauthPassword : undefined,
        },
      });
      setShowCreateModal(false);
      setNewUserId('');
      setNewName('');
      setNewEmail('');
      setNewEmployeeId('');
      setNewPhone('');
      setNewInitialPassword('');
      setCreateReauthPassword('');
      await loadUsersAndSettings();
      await onAdminStateChanged();
      setFeedback({
        type: 'ok',
        text: `User account created with salted scrypt password hash and recorded in audit history.`,
      });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Failed to create user.' });
    } finally {
      setBusy(null);
    }
  };

  const handleSaveEditUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editUser) return;
    setFeedback(null);
    setBusy(editUser.id);
    try {
      await apiRequest(`/api/iam/users/${editUser.id}`, {
        method: 'PATCH',
        body: {
          name: editUser.name,
          email: editUser.email,
          employeeId: editUser.employeeId || '',
          phone: editUser.phone || '',
          employmentStatus: editUser.employmentStatus,
          location: editUser.location || '',
          businessUnit: editUser.businessUnit || '',
          reportingManager: editUser.reportingManager || '',
          branch: editUser.branch,
          region: editUser.region,
          role: editUser.role,
          status: editUser.status,
          approvalLimitLakhs: editUser.approvalLimitLakhs,
          products: editUser.products,
          reauthPassword: editReauthPassword || undefined,
        },
      });
      setEditUser(null);
      setEditReauthPassword('');
      await loadUsersAndSettings();
      await onAdminStateChanged();
      setFeedback({ type: 'ok', text: `User account ${editUser.id} updated and audited.` });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'User update failed.' });
    } finally {
      setBusy(null);
    }
  };

  const handleQuickStatusChange = async (target: UserAccount, nextStatus: UserAccountStatus) => {
    setFeedback(null);
    setBusy(target.id);
    try {
      await apiRequest(`/api/iam/users/${target.id}`, {
        method: 'PATCH',
        body: { status: nextStatus },
      });
      await loadUsersAndSettings();
      await onAdminStateChanged();
      setFeedback({ type: 'ok', text: `Account ${target.id} status changed to ${nextStatus}.` });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Status update blocked.' });
    } finally {
      setBusy(null);
    }
  };

  const handleInitiateReset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!resetTarget) return;
    setFeedback(null);
    setBusy('RESET_INIT');
    try {
      const res = await apiRequest<{
        userId: string;
        email: string;
        resetToken: string;
        expiresAt: string;
        expiryMinutes: number;
        deliveryChannel?: string;
        localOnlyNotice?: string;
      }>(`/api/iam/users/${resetTarget.id}/password-reset`, {
        method: 'POST',
        body: { reauthPassword: resetReauthPassword },
      });
      setIssuedReset(res);
      setResetReauthPassword('');
      await loadUsersAndSettings();
      setFeedback({
        type: 'ok',
        text: `Issued expiring single-use reset token for ${res.userId} (local dev delivery only). Existing sessions revoked; token is never logged.`,
      });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Failed to initiate password reset.' });
    } finally {
      setBusy(null);
    }
  };

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!settings) return;
    setFeedback(null);
    setBusy('SAVE_SETTINGS');
    try {
      const res = await apiRequest<{ settings: SecuritySettings }>('/api/iam/security-settings', {
        method: 'PATCH',
        body: {
          ...settings,
          reauthPassword: settingsReauthPassword,
        },
      });
      setSettings(res.settings);
      setSettingsReauthPassword('');
      await onAdminStateChanged();
      setFeedback({ type: 'ok', text: 'Security settings updated after password re-authentication and audited.' });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Failed to save security settings.' });
    } finally {
      setBusy(null);
    }
  };

  const handleUpdateGate = async (gate: ReleaseGateItem, nextStatus: ReleaseGateItem['status']) => {
    setFeedback(null);
    setBusy(gate.id);
    try {
      await apiRequest(`/api/admin/release-gates/${gate.id}`, {
        method: 'PATCH',
        body: { status: nextStatus, notes: gate.notes },
      });
      await loadUsersAndSettings();
      setFeedback({ type: 'ok', text: `Release gate ${gate.id} updated to ${nextStatus}.` });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Release gate update failed.' });
    } finally {
      setBusy(null);
    }
  };

  const handleExportBackup = async () => {
    setFeedback(null);
    setBusy('BACKUP_EXPORT');
    try {
      const res = await downloadLogicalBackup();
      setBackupResult(
        `Exported snapshot at ${new Date(res.exportedAt).toLocaleString()} · SHA-256: ${res.sha256Checksum.slice(0, 20)}... · ${res.counts.applications} apps, ${res.counts.users} users (credentials excluded).`
      );
      setFeedback({ type: 'ok', text: 'Local logical backup snapshot exported with SHA-256 integrity checksum.' });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Backup export failed.' });
    } finally {
      setBusy(null);
    }
  };

  const handleVerifyRestoreFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setFeedback(null);
    setRestoreResult(null);
    setBusy('RESTORE_VERIFY');
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      const res = await apiRequest<{
        verified: boolean;
        verifiedAt: string;
        schemaVersion: string;
        counts: Record<string, number>;
      }>('/api/admin/restore-verify', {
        method: 'POST',
        body: parsed,
      });
      setRestoreResult(
        `Restore verification PASSED (${new Date(res.verifiedAt).toLocaleTimeString()}) · Schema ${res.schemaVersion} · ${res.counts.applications} applications, ${res.counts.policyRules} policies verified against SHA-256 checksum.`
      );
      setFeedback({ type: 'ok', text: 'Backup snapshot SHA-256 checksum and structure verified for restore.' });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Restore verification failed.' });
    } finally {
      setBusy(null);
      e.target.value = '';
    }
  };

  const handleRestoreSnapshotFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (!restoreReauthPassword) {
      setFeedback({ type: 'err', text: 'Enter your current System Administrator password before applying a snapshot restore.' });
      e.target.value = '';
      return;
    }
    setFeedback(null);
    setRestoreResult(null);
    setBusy('RESTORE_APPLY');
    try {
      const text = await file.text();
      const snapshot = JSON.parse(text);
      const res = await apiRequest<{
        ok: boolean;
        restoredAt: string;
        applicationsRestored: number;
        leadsRestored: number;
        policiesRestored: number;
      }>('/api/admin/restore', {
        method: 'POST',
        body: { reauthPassword: restoreReauthPassword, snapshot },
      });
      setRestoreReauthPassword('');
      setRestoreResult(
        `Snapshot RESTORED (${new Date(res.restoredAt).toLocaleTimeString()}) · ${res.applicationsRestored} applications, ${res.leadsRestored} leads, ${res.policiesRestored} policies restored. IAM credentials and bootstrap lock preserved.`
      );
      await onAdminStateChanged();
      setFeedback({ type: 'ok', text: 'Logical backup snapshot verified and restored atomically.' });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Snapshot restore failed.' });
    } finally {
      setBusy(null);
      e.target.value = '';
    }
  };

  const handleResetSynthetic = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    setBusy('RESET_SYNTHETIC');
    try {
      const res = await apiRequest<{
        policiesRestored: number;
        leadsRestored: number;
        applicationsRestored: number;
      }>('/api/admin/reset-synthetic', {
        method: 'POST',
        body: { reauthPassword: syntheticReauthPassword },
      });
      setSyntheticReauthPassword('');
      await onAdminStateChanged();
      setFeedback({
        type: 'ok',
        text: `Synthetic test fixtures reset (${res.applicationsRestored} applications, ${res.leadsRestored} leads, ${res.policiesRestored} policies). Real IAM accounts and credentials preserved.`,
      });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Synthetic reset failed.' });
    } finally {
      setBusy(null);
    }
  };

  if (loading && !settings) {
    return <div className="h-64 bg-white border border-slate-200 rounded-lg animate-pulse" />;
  }

  const filteredUsers = users.filter((u) => {
    const q = userSearch.trim().toLowerCase();
    if (!q) return true;
    return (
      u.id.toLowerCase().includes(q) ||
      u.name.toLowerCase().includes(q) ||
      u.email.toLowerCase().includes(q) ||
      USER_ROLE_LABELS[u.role].toLowerCase().includes(q) ||
      u.branch.toLowerCase().includes(q) ||
      (u.employeeId || '').toLowerCase().includes(q)
    );
  });

  const filteredAuthEvents = authEvents.filter((ev) => {
    const q = authSearch.trim().toLowerCase();
    if (!q) return true;
    return (
      ev.eventType.toLowerCase().includes(q) ||
      ev.actorName.toLowerCase().includes(q) ||
      (ev.targetIdentifier || '').toLowerCase().includes(q) ||
      ev.summary.toLowerCase().includes(q) ||
      ev.correlationId.toLowerCase().includes(q)
    );
  });

  const activeAdminCount = users.filter((u) => u.role === 'SYSTEM_ADMIN' && u.status === 'ACTIVE').length;
  const originalEditUser = editUser ? users.find((u) => u.id === editUser.id) : undefined;
  const editRequiresReauth = Boolean(
    editUser &&
      originalEditUser &&
      editUser.role !== originalEditUser.role &&
      (editUser.role === 'SYSTEM_ADMIN' || originalEditUser.role === 'SYSTEM_ADMIN')
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-slate-900">
            System Administration &amp; Identity Management
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Manage user accounts, RBAC organisational mapping, credential security policies, login audit logs, and zero-cost baseline controls.
          </p>
        </div>
        {isAdmin && tab === 'USERS' && (
          <button
            type="button"
            onClick={() => setShowCreateModal(true)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md whitespace-nowrap shrink-0"
          >
            <UserPlus className="w-3.5 h-3.5" />
            <span>Create User Account</span>
          </button>
        )}
      </div>

      {feedback && (
        <div
          className={`p-3.5 rounded-md text-xs border ${
            feedback.type === 'ok'
              ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
              : 'bg-red-50 border-red-200 text-red-700'
          }`}
        >
          {feedback.text}
        </div>
      )}

      {/* Sub-navigation */}
      <div className="border-b border-slate-200 flex items-center gap-6 overflow-x-auto">
        {(
          [
            ['USERS', `User Management (${users.length})`],
            ['SECURITY_SETTINGS', 'Security Settings'],
            ['AUTH_AUDIT', 'Login History & Security Audit'],
            ['ZERO_COST_BASELINE', 'Zero-Cost Baseline, Backup & Gates'],
          ] as [AdminTab, string][]
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => setTab(key)}
            className={`pb-3 text-xs font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 ${
              tab === key
                ? 'border-blue-700 text-blue-700'
                : 'border-transparent text-slate-600 hover:text-slate-900'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* TAB 1: USER MANAGEMENT (SECTION 25.2) */}
      {tab === 'USERS' && (
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900">
                User Lifecycle &amp; Organisational Mapping Directory
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Active System Administrators: <span className="font-mono font-semibold text-slate-800">{activeAdminCount}</span> · Last Active System Administrator protection (IAM-USER-008) is enforced server-side. Passwords are stored as salted scrypt hashes only and cannot be viewed.
              </p>
            </div>
            <div className="relative w-64 shrink-0">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                value={userSearch}
                onChange={(e) => setUserSearch(e.target.value)}
                placeholder="Search ID, name, role, branch..."
                className="w-full pl-9 pr-3 py-1.5 text-xs border border-slate-300 rounded-md"
              />
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500">
                  <th className="text-left font-medium px-6 py-3">User ID &amp; Profile</th>
                  <th className="text-left font-medium px-4 py-3">Role &amp; Org Mapping</th>
                  <th className="text-left font-medium px-4 py-3">Status</th>
                  <th className="text-left font-medium px-4 py-3">Security &amp; Login Activity</th>
                  <th className="text-right font-medium px-6 py-3">Lifecycle Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {filteredUsers.map((u) => (
                  <tr key={u.id} className="hover:bg-slate-50/60 align-top">
                    <td className="px-6 py-3.5">
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-semibold text-slate-900">{u.id}</span>
                        {u.isSynthetic && (
                          <span className="text-[11px] text-amber-700 font-medium">Synthetic Fixture</span>
                        )}
                      </div>
                      <div className="font-medium text-slate-800 mt-0.5">{u.name}</div>
                      <div className="font-mono text-[11px] text-slate-500">{u.email}</div>
                      <div className="text-[11px] text-slate-400 mt-0.5">
                        {u.employeeId ? `Emp: ${u.employeeId}` : 'No Emp ID'}
                        {u.phone ? ` · ${u.phone}` : ''}
                      </div>
                    </td>
                    <td className="px-4 py-3.5">
                      <div className="font-semibold text-slate-900">{USER_ROLE_LABELS[u.role]}</div>
                      <div className="text-slate-600 mt-0.5">
                        {u.branch} · {u.region}
                        {u.location ? ` (${u.location})` : ''}
                      </div>
                      <div className="text-[11px] text-slate-500 mt-0.5">
                        {u.businessUnit || 'Unassigned BU'}
                        {u.reportingManager ? ` · Reports to ${u.reportingManager}` : ''}
                      </div>
                      {u.approvalLimitLakhs > 0 && (
                        <div className="text-[11px] font-mono text-slate-600 mt-0.5">
                          Approval Authority: ₹{u.approvalLimitLakhs}L
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3.5 whitespace-nowrap">
                      <div
                        className={`font-semibold ${
                          u.status === 'ACTIVE'
                            ? 'text-emerald-700'
                            : u.status === 'LOCKED' || u.status === 'SUSPENDED'
                              ? 'text-red-700'
                              : 'text-slate-500'
                        }`}
                      >
                        {u.status}
                      </div>
                      <div className="text-[11px] text-slate-500 mt-0.5">
                        {(u.employmentStatus || 'ACTIVE_EMPLOYEE').replace(/_/g, ' ')}
                      </div>
                    </td>
                    <td className="px-4 py-3.5 whitespace-nowrap">
                      <div className="text-slate-700">
                        Last login:{' '}
                        <span className="font-mono text-[11px]">
                          {u.lastLoginAt ? new Date(u.lastLoginAt).toLocaleString() : 'Never'}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-500 mt-0.5">
                        Failed logins:{' '}
                        <span className="font-mono font-semibold text-slate-700">{u.failedLoginCount || 0}</span> · TOTP MFA:{' '}
                        <span className={u.mfaEnrolled ? 'text-emerald-700 font-medium' : 'text-slate-500'}>
                          {u.mfaEnrolled ? 'Enrolled' : 'Not enrolled'}
                        </span>
                      </div>
                      {u.mustChangePassword && (
                        <div className="text-[11px] text-amber-700 font-medium mt-0.5">
                          Password change required at next sign-in
                        </div>
                      )}
                    </td>
                    <td className="px-6 py-3.5 text-right whitespace-nowrap">
                      {isAdmin ? (
                        <div className="inline-flex items-center gap-3">
                          <button
                            type="button"
                            onClick={() => {
                              setEditUser({ ...u });
                              setEditReauthPassword('');
                            }}
                            className="inline-flex items-center gap-1 text-blue-700 hover:underline font-medium"
                          >
                            <Edit3 className="w-3.5 h-3.5" />
                            <span>Edit</span>
                          </button>
                          {u.status !== 'ARCHIVED' && (
                            <button
                              type="button"
                              onClick={() => {
                                setResetTarget(u);
                                setResetReauthPassword('');
                                setIssuedReset(null);
                              }}
                              className="inline-flex items-center gap-1 text-slate-700 hover:text-slate-900 font-medium"
                            >
                              <KeyRound className="w-3.5 h-3.5" />
                              <span>Reset Password</span>
                            </button>
                          )}
                          {u.status === 'LOCKED' ? (
                            <button
                              type="button"
                              disabled={busy === u.id}
                              onClick={() => handleQuickStatusChange(u, 'ACTIVE')}
                              className="text-emerald-700 hover:underline font-medium"
                            >
                              Unlock
                            </button>
                          ) : u.status === 'ACTIVE' ? (
                            <button
                              type="button"
                              disabled={busy === u.id}
                              onClick={() => handleQuickStatusChange(u, 'SUSPENDED')}
                              className="text-red-700 hover:underline font-medium"
                            >
                              Suspend
                            </button>
                          ) : u.status !== 'ARCHIVED' ? (
                            <button
                              type="button"
                              disabled={busy === u.id}
                              onClick={() => handleQuickStatusChange(u, 'ACTIVE')}
                              className="text-emerald-700 hover:underline font-medium"
                            >
                              Activate
                            </button>
                          ) : null}
                        </div>
                      ) : (
                        <span className="text-slate-400">Read-only (Auditor)</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* TAB 2: SECURITY SETTINGS (SECTION 25.5) */}
      {tab === 'SECURITY_SETTINGS' && settings && (
        <form onSubmit={handleSaveSettings} className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900">
                Password Policy, MFA Policy, Lockout &amp; Session Controls
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                All security policy updates require System Administrator password re-authentication (IAM-AUTH-004) and are logged to the audit trail.
              </p>
            </div>
            {settings.updatedAt && (
              <span className="text-[11px] font-mono text-slate-500">
                Updated {new Date(settings.updatedAt).toLocaleString()} by {settings.updatedBy}
              </span>
            )}
          </div>

          <div className="p-6 space-y-6">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              {/* Password Policy */}
              <div className="space-y-3">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                  Password Complexity Policy
                </h3>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Minimum Password Length (8–32)
                  </label>
                  <input
                    type="number"
                    min={8}
                    max={32}
                    disabled={!isAdmin}
                    value={settings.minPasswordLength}
                    onChange={(e) =>
                      setSettings({ ...settings, minPasswordLength: Number(e.target.value) })
                    }
                    className="w-32 px-3 py-1.5 text-sm font-mono border border-slate-300 rounded-md disabled:bg-slate-50"
                  />
                </div>
                <label className="flex items-center gap-2 text-xs text-slate-700">
                  <input
                    type="checkbox"
                    disabled={!isAdmin}
                    checked={settings.requireUppercase}
                    onChange={(e) => setSettings({ ...settings, requireUppercase: e.target.checked })}
                    className="rounded border-slate-300"
                  />
                  <span>Require at least one uppercase letter</span>
                </label>
                <label className="flex items-center gap-2 text-xs text-slate-700">
                  <input
                    type="checkbox"
                    disabled={!isAdmin}
                    checked={settings.requireNumber}
                    onChange={(e) => setSettings({ ...settings, requireNumber: e.target.checked })}
                    className="rounded border-slate-300"
                  />
                  <span>Require at least one numeric digit</span>
                </label>
                <label className="flex items-center gap-2 text-xs text-slate-700">
                  <input
                    type="checkbox"
                    disabled={!isAdmin}
                    checked={settings.requireSpecialChar}
                    onChange={(e) => setSettings({ ...settings, requireSpecialChar: e.target.checked })}
                    className="rounded border-slate-300"
                  />
                  <span>Require at least one special character</span>
                </label>
                <label className="flex items-center gap-2 text-xs text-slate-700">
                  <input
                    type="checkbox"
                    disabled={!isAdmin}
                    checked={settings.rejectCommonPasswords}
                    onChange={(e) =>
                      setSettings({ ...settings, rejectCommonPasswords: e.target.checked })
                    }
                    className="rounded border-slate-300"
                  />
                  <span>Reject known weak / breached common passwords</span>
                </label>
              </div>

              {/* Lockout, Session & MFA */}
              <div className="space-y-3">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                  MFA, Lockout &amp; Session Controls
                </h3>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    RFC 6238 TOTP MFA Policy
                  </label>
                  <select
                    disabled={!isAdmin}
                    value={settings.mfaPolicy}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        mfaPolicy: e.target.value as SecuritySettings['mfaPolicy'],
                      })
                    }
                    className="w-full px-3 py-2 text-xs bg-white border border-slate-300 rounded-md disabled:bg-slate-50"
                  >
                    <option value="OPTIONAL">Optional for all users</option>
                    <option value="PRIVILEGED_ROLES">Required for Privileged Roles (Server-Enforced)</option>
                    <option value="ALL_USERS">Required for All Users (Server-Enforced)</option>
                  </select>
                  <p className={`text-[11px] mt-1 ${totpKeyConfigured ? 'text-emerald-700' : 'text-amber-700'}`}>
                    {totpKeyConfigured
                      ? 'LOS_TOTP_ENCRYPTION_KEY is configured (AES-256-GCM at-rest protection active).'
                      : 'LOS_TOTP_ENCRYPTION_KEY is not configured. Set a 32-byte external key in .env before enrolling TOTP MFA or enforcing a mandatory MFA policy.'}
                  </p>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">
                      Max Failed Logins
                    </label>
                    <input
                      type="number"
                      min={3}
                      max={15}
                      disabled={!isAdmin}
                      value={settings.maxFailedLoginAttempts}
                      onChange={(e) =>
                        setSettings({ ...settings, maxFailedLoginAttempts: Number(e.target.value) })
                      }
                      className="w-full px-3 py-1.5 text-sm font-mono border border-slate-300 rounded-md disabled:bg-slate-50"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">
                      Lockout Duration (Min)
                    </label>
                    <input
                      type="number"
                      min={1}
                      max={1440}
                      disabled={!isAdmin}
                      value={settings.lockoutDurationMinutes}
                      onChange={(e) =>
                        setSettings({ ...settings, lockoutDurationMinutes: Number(e.target.value) })
                      }
                      className="w-full px-3 py-1.5 text-sm font-mono border border-slate-300 rounded-md disabled:bg-slate-50"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">
                      Session Expiry (Min)
                    </label>
                    <input
                      type="number"
                      min={15}
                      max={1440}
                      disabled={!isAdmin}
                      value={settings.sessionDurationMinutes}
                      onChange={(e) =>
                        setSettings({ ...settings, sessionDurationMinutes: Number(e.target.value) })
                      }
                      className="w-full px-3 py-1.5 text-sm font-mono border border-slate-300 rounded-md disabled:bg-slate-50"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">
                      Reset Token TTL (Min)
                    </label>
                    <input
                      type="number"
                      min={5}
                      max={120}
                      disabled={!isAdmin}
                      value={settings.passwordResetExpiryMinutes}
                      onChange={(e) =>
                        setSettings({
                          ...settings,
                          passwordResetExpiryMinutes: Number(e.target.value),
                        })
                      }
                      className="w-full px-3 py-1.5 text-sm font-mono border border-slate-300 rounded-md disabled:bg-slate-50"
                    />
                  </div>
                </div>
              </div>
            </div>

            {/* Explicitly Isolated Local Test Role Simulation */}
            <div className="pt-4 border-t border-slate-200">
              <label className="flex items-start gap-3 text-xs text-slate-800">
                <input
                  type="checkbox"
                  disabled={!isAdmin || isProduction}
                  checked={settings.allowTestRoleSimulation}
                  onChange={(e) =>
                    setSettings({ ...settings, allowTestRoleSimulation: e.target.checked })
                  }
                  className="mt-0.5 rounded border-slate-300"
                />
                <span>
                    <strong className="font-semibold text-slate-900">
                      Enable Isolated Local Test Role Simulation (Off by Default · Non-Production Only)
                    </strong>
                    <span className="block text-slate-500 mt-0.5">
                      {isProduction
                        ? 'Disabled permanently in release builds (NODE_ENV=production or LOS_RELEASE_BUILD=true).'
                        : 'Per Section 21.6 & 25.4, unrestricted role switching is disabled in release builds. Only when explicitly enabled here in a local non-production environment may an authenticated System Administrator test synthetic operational personas with full audit logging.'}
                    </span>
                </span>
              </label>
            </div>

            {isAdmin && (
              <div className="pt-4 border-t border-slate-200 flex flex-col sm:flex-row sm:items-end justify-between gap-4">
                <div className="w-full sm:w-80">
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Administrator Password Re-Authentication (Required)
                  </label>
                  <input
                    type="password"
                    required
                    value={settingsReauthPassword}
                    onChange={(e) => setSettingsReauthPassword(e.target.value)}
                    placeholder="Confirm your current password"
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
                <button
                  type="submit"
                  disabled={busy === 'SAVE_SETTINGS'}
                  className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md whitespace-nowrap shrink-0 disabled:opacity-50"
                >
                  <Save className="w-3.5 h-3.5" />
                  <span>{busy === 'SAVE_SETTINGS' ? 'Verifying & Saving...' : 'Save Security Settings'}</span>
                </button>
              </div>
            )}
          </div>
        </form>
      )}

      {/* TAB 3: LOGIN HISTORY & SECURITY AUDIT (IAM-AUD-001..005) */}
      {tab === 'AUTH_AUDIT' && (
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900">
                Login History &amp; Authentication Security Audit
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Access to this view is restricted to System Administrator and Auditor roles and is itself logged (IAM-AUD-005). Passwords, TOTP codes, and reset tokens are never recorded.
              </p>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <div className="relative w-60">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  value={authSearch}
                  onChange={(e) => setAuthSearch(e.target.value)}
                  placeholder="Filter event, actor, correlation..."
                  className="w-full pl-9 pr-3 py-1.5 text-xs border border-slate-300 rounded-md"
                />
              </div>
              <button
                type="button"
                onClick={loadAuthEvents}
                className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Refresh</span>
              </button>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500">
                  <th className="text-left font-medium px-6 py-3">Timestamp</th>
                  <th className="text-left font-medium px-4 py-3">Event Type &amp; Outcome</th>
                  <th className="text-left font-medium px-4 py-3">Actor / Target</th>
                  <th className="text-left font-medium px-4 py-3">Correlation ID</th>
                  <th className="text-left font-medium px-6 py-3">Summary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {filteredAuthEvents.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-6 py-8 text-center text-slate-500">
                      No authentication events recorded yet.
                    </td>
                  </tr>
                ) : (
                  filteredAuthEvents.map((ev) => (
                    <tr key={ev.id} className="hover:bg-slate-50/60">
                      <td className="px-6 py-3 font-mono text-slate-500 whitespace-nowrap">
                        {new Date(ev.timestamp).toLocaleString()}
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <div className="font-mono font-semibold text-slate-900">{ev.eventType}</div>
                        <div
                          className={`text-[11px] font-semibold ${
                            ev.outcome === 'SUCCESS'
                              ? 'text-emerald-700'
                              : ev.outcome === 'BLOCKED'
                                ? 'text-amber-700'
                                : 'text-red-700'
                          }`}
                        >
                          {ev.outcome}
                        </div>
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <div className="font-medium text-slate-900">{ev.actorName}</div>
                        <div className="text-[11px] text-slate-500">
                          {ev.actorRole}
                          {ev.targetIdentifier ? ` · Target: ${ev.targetIdentifier}` : ''}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-600 whitespace-nowrap">
                        {ev.correlationId}
                      </td>
                      <td className="px-6 py-3 text-slate-700">{ev.summary}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* TAB 4: ZERO-COST BASELINE, BACKUP & RELEASE GATES (SECTION 21) */}
      {tab === 'ZERO_COST_BASELINE' && baseline && (
        <div className="space-y-6">
          {/* Production Boundary Warning (Section 21.9) */}
          <div className="bg-white border border-slate-200 rounded-lg p-5 flex items-start gap-3">
            <ShieldAlert className="w-5 h-5 text-amber-700 shrink-0 mt-0.5" />
            <div className="text-xs text-slate-700 space-y-1">
              <div className="font-semibold text-slate-900">
                Production Boundary Notice — Local Zero-Cost Baseline Only (Section 21.9)
              </div>
              <p>
                Active Database Engine: <span className="font-mono font-semibold">{baseline.dbEngine.toUpperCase()}</span> · Mode:{' '}
                <span className="font-mono font-semibold">{baseline.environmentMode}</span>. This local zero-cost build is suitable for development, demonstrations, and internal UAT using synthetic data only. It is not a production environment and must not process real customer data until Gate G6 (hosting, TLS, off-device DR backups, live provider contracts, and compliance sign-off) is formally approved.
              </p>
            </div>
          </div>

          {/* Local Backup, Restore Verification & Synthetic Data Reset */}
          <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200">
              <h2 className="font-display text-base font-semibold text-slate-900">
                Local Backup, Restore Verification &amp; Synthetic Fixture Reset (Section 21.7 &amp; 21.10)
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">{baseline.backupProcedures.warning}</p>
            </div>
            <div className="p-6 space-y-5">
              <div className="flex flex-wrap items-center gap-3">
                {isAdmin && (
                  <>
                    <button
                      type="button"
                      disabled={busy === 'BACKUP_EXPORT'}
                      onClick={handleExportBackup}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-[#0B1F3A] hover:bg-slate-800 rounded-md whitespace-nowrap disabled:opacity-50"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>{busy === 'BACKUP_EXPORT' ? 'Exporting...' : 'Download Local Backup Snapshot (.json)'}</span>
                    </button>

                    <label className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md cursor-pointer whitespace-nowrap">
                      <Upload className="w-3.5 h-3.5" />
                      <span>{busy === 'RESTORE_VERIFY' ? 'Verifying...' : 'Verify Restore Snapshot (.json)'}</span>
                      <input
                        type="file"
                        accept=".json,application/json"
                        onChange={handleVerifyRestoreFile}
                        className="hidden"
                      />
                    </label>

                    <div className="inline-flex items-center gap-2 pl-2 border-l border-slate-200">
                      <input
                        type="password"
                        value={restoreReauthPassword}
                        onChange={(e) => setRestoreReauthPassword(e.target.value)}
                        placeholder="Admin password to restore"
                        className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md w-44"
                      />
                      <label className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-amber-900 bg-amber-50 border border-amber-300 hover:bg-amber-100 rounded-md cursor-pointer whitespace-nowrap">
                        <Upload className="w-3.5 h-3.5" />
                        <span>{busy === 'RESTORE_APPLY' ? 'Restoring...' : 'Restore Snapshot (.json)'}</span>
                        <input
                          type="file"
                          accept=".json,application/json"
                          onChange={handleRestoreSnapshotFile}
                          className="hidden"
                        />
                      </label>
                    </div>
                  </>
                )}
              </div>

              {backupResult && (
                <div className="p-3 bg-slate-50 border border-slate-200 rounded-md text-xs font-mono text-slate-700">
                  {backupResult}
                </div>
              )}
              {restoreResult && (
                <div className="p-3 bg-emerald-50 border border-emerald-200 rounded-md text-xs text-emerald-800 flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>{restoreResult}</span>
                </div>
              )}

              {/* Documented Local CLI Procedures */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                <div className="p-4 bg-slate-50 border border-slate-200 rounded-md space-y-2">
                  <div className="font-semibold text-slate-900 flex items-center gap-1.5">
                    <Database className="w-3.5 h-3.5 text-blue-700" />
                    <span>PostgreSQL Community Edition Backup / Restore</span>
                  </div>
                  <div className="text-[11px] text-slate-500">Backup:</div>
                  <code className="block p-2 bg-white border border-slate-200 rounded font-mono text-[11px] text-slate-800 overflow-x-auto">
                    {baseline.backupProcedures.postgresBackup}
                  </code>
                  <div className="text-[11px] text-slate-500">Restore:</div>
                  <code className="block p-2 bg-white border border-slate-200 rounded font-mono text-[11px] text-slate-800 overflow-x-auto">
                    {baseline.backupProcedures.postgresRestore}
                  </code>
                </div>
                <div className="p-4 bg-slate-50 border border-slate-200 rounded-md space-y-2">
                  <div className="font-semibold text-slate-900 flex items-center gap-1.5">
                    <Database className="w-3.5 h-3.5 text-blue-700" />
                    <span>Local SQLite Fallback Backup / Restore</span>
                  </div>
                  <div className="text-[11px] text-slate-500">Backup:</div>
                  <code className="block p-2 bg-white border border-slate-200 rounded font-mono text-[11px] text-slate-800 overflow-x-auto">
                    {baseline.backupProcedures.sqliteBackup}
                  </code>
                  <div className="text-[11px] text-slate-500">Restore:</div>
                  <code className="block p-2 bg-white border border-slate-200 rounded font-mono text-[11px] text-slate-800 overflow-x-auto">
                    {baseline.backupProcedures.sqliteRestore}
                  </code>
                </div>
              </div>

              {/* Reset & Repopulate Synthetic Test Data */}
              {isAdmin && (
                <form
                  onSubmit={handleResetSynthetic}
                  className="pt-4 border-t border-slate-200 flex flex-col sm:flex-row sm:items-end justify-between gap-4"
                >
                  <div>
                    <div className="text-xs font-semibold text-slate-900">
                      Reset &amp; Repopulate Synthetic Test Data (Section 21.10)
                    </div>
                    <p className="text-xs text-slate-500 mt-0.5">
                      Restores the 3 synthetic loan cases, leads, policy rules, and open decisions to clean fixtures while preserving real IAM users, credentials, and audit trails.
                    </p>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <input
                      type="password"
                      required
                      value={syntheticReauthPassword}
                      onChange={(e) => setSyntheticReauthPassword(e.target.value)}
                      placeholder="Confirm admin password"
                      className="px-3 py-1.5 text-xs border border-slate-300 rounded-md w-48"
                    />
                    <button
                      type="submit"
                      disabled={busy === 'RESET_SYNTHETIC'}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-red-700 bg-red-50 hover:bg-red-100 border border-red-200 rounded-md whitespace-nowrap disabled:opacity-50"
                    >
                      <RotateCcw className="w-3.5 h-3.5" />
                      <span>{busy === 'RESET_SYNTHETIC' ? 'Resetting...' : 'Reset Synthetic Data'}</span>
                    </button>
                  </div>
                </form>
              )}
            </div>
          </section>

          {/* Zero-Cost Register Table (Section 21.1 & 21.10) */}
          <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
              <div>
                <h2 className="font-display text-base font-semibold text-slate-900">
                  Zero-Cost Project Tool &amp; Service Register
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Confirms every active dependency is free, open-source, or locally operated with zero recurring paid charges.
                </p>
              </div>
              <span className="font-mono text-sm font-bold text-emerald-700">Total Cost: ₹0 / mo</span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500">
                    <th className="text-left font-medium px-6 py-3">Layer</th>
                    <th className="text-left font-medium px-4 py-3">Tool / Component</th>
                    <th className="text-left font-medium px-4 py-3">Licence</th>
                    <th className="text-left font-medium px-4 py-3">Control Rule</th>
                    <th className="text-right font-medium px-6 py-3">Monthly Cost</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {baseline.costRegister.map((item) => (
                    <tr key={item.layer} className="hover:bg-slate-50/60">
                      <td className="px-6 py-3 font-medium text-slate-900 whitespace-nowrap">{item.layer}</td>
                      <td className="px-4 py-3 text-slate-800">{item.toolName}</td>
                      <td className="px-4 py-3 text-slate-600 whitespace-nowrap">{item.licenseType}</td>
                      <td className="px-4 py-3 text-slate-600">{item.controlRule}</td>
                      <td className="px-6 py-3 text-right font-mono font-semibold text-emerald-700 whitespace-nowrap">
                        ₹{item.monthlyCostInr}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {/* Release Gates G0-G6 (Section 21.8) */}
          <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200">
              <h2 className="font-display text-base font-semibold text-slate-900">
                Zero-Cost Development Release Gates (G0–G5 Local UAT vs G6 Production Readiness)
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Production-readiness gate G6 is explicitly separated from local UAT acceptance and cannot be passed in the local baseline.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500">
                    <th className="text-left font-medium px-6 py-3">Gate</th>
                    <th className="text-left font-medium px-4 py-3">Scope</th>
                    <th className="text-left font-medium px-4 py-3">Exit Criteria</th>
                    <th className="text-left font-medium px-4 py-3">Status</th>
                    <th className="text-right font-medium px-6 py-3">Update</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {baseline.releaseGates.map((gate) => (
                    <tr key={gate.id} className="hover:bg-slate-50/60">
                      <td className="px-6 py-3 font-semibold text-slate-900 whitespace-nowrap">{gate.name}</td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <span
                          className={`font-medium ${
                            gate.scope === 'PRODUCTION_READINESS' ? 'text-amber-700' : 'text-slate-600'
                          }`}
                        >
                          {gate.scope === 'PRODUCTION_READINESS' ? 'Production Boundary' : 'Local UAT'}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-slate-700">
                        <div>{gate.exitCriteria}</div>
                        {gate.notes && <div className="text-[11px] text-slate-500 mt-0.5">{gate.notes}</div>}
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <span
                          className={`font-semibold ${
                            gate.status === 'PASSED'
                              ? 'text-emerald-700'
                              : gate.status === 'DEFERRED_PRE_PROD'
                                ? 'text-amber-700'
                                : 'text-blue-700'
                          }`}
                        >
                          {gate.status.replace(/_/g, ' ')}
                        </span>
                        {gate.verifiedBy && (
                          <div className="text-[11px] text-slate-400">{gate.verifiedBy}</div>
                        )}
                      </td>
                      <td className="px-6 py-3 text-right whitespace-nowrap">
                        {isAdmin && gate.id !== 'G6' ? (
                          <select
                            disabled={busy === gate.id}
                            value={gate.status}
                            onChange={(e) =>
                              handleUpdateGate(gate, e.target.value as ReleaseGateItem['status'])
                            }
                            aria-label={`Update ${gate.id} status`}
                            className="px-2 py-1 text-xs bg-white border border-slate-300 rounded"
                          >
                            <option value="NOT_STARTED">Not Started</option>
                            <option value="IN_PROGRESS">In Progress</option>
                            <option value="PASSED">Passed (Local UAT)</option>
                          </select>
                        ) : (
                          <span className="text-slate-400">
                            {gate.id === 'G6' ? 'Pre-Prod Only' : 'Read-only'}
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {/* CREATE USER MODAL */}
      {showCreateModal && (
        <div className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4 overflow-y-auto">
          <div className="bg-white border border-slate-200 rounded-lg w-full max-w-2xl overflow-hidden my-8">
            <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
              <h2 className="font-display text-base font-semibold text-slate-900">
                Create New User Account (IAM-USER-001)
              </h2>
              <button
                type="button"
                onClick={() => setShowCreateModal(false)}
                className="p-1.5 text-slate-400 hover:text-slate-700"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleCreateUser} className="p-6 space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Unique User ID *</label>
                  <input
                    required
                    value={newUserId}
                    onChange={(e) => setNewUserId(e.target.value.toUpperCase())}
                    placeholder="USR-CRED-02"
                    className="w-full px-3 py-1.5 text-xs font-mono border border-slate-300 rounded-md"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Full Name *</label>
                  <input
                    required
                    value={newName}
                    onChange={(e) => setNewName(e.target.value)}
                    placeholder="Ananya Deshpande"
                    className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Employee ID</label>
                  <input
                    value={newEmployeeId}
                    onChange={(e) => setNewEmployeeId(e.target.value)}
                    placeholder="EMP-2045"
                    className="w-full px-3 py-1.5 text-xs font-mono border border-slate-300 rounded-md"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Email *</label>
                  <input
                    type="email"
                    required
                    value={newEmail}
                    onChange={(e) => setNewEmail(e.target.value)}
                    placeholder="user@loanfac.in"
                    className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Phone</label>
                  <input
                    value={newPhone}
                    onChange={(e) => setNewPhone(e.target.value)}
                    placeholder="+91-98200-00000"
                    className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Employment Status</label>
                  <select
                    value={newEmploymentStatus}
                    onChange={(e) => setNewEmploymentStatus(e.target.value as EmploymentStatus)}
                    className="w-full px-3 py-1.5 text-xs bg-white border border-slate-300 rounded-md"
                  >
                    <option value="ACTIVE_EMPLOYEE">Active Employee</option>
                    <option value="CONTRACTOR">Contractor</option>
                    <option value="EXTERNAL_DSA">External DSA</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">RBAC Role *</label>
                  <select
                    value={newRole}
                    onChange={(e) => setNewRole(e.target.value as UserRole)}
                    className="w-full px-3 py-1.5 text-xs bg-white border border-slate-300 rounded-md"
                  >
                    {ALL_ROLES.map((r) => (
                      <option key={r} value={r}>
                        {USER_ROLE_LABELS[r]}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Branch *</label>
                  <input
                    required
                    value={newBranch}
                    onChange={(e) => setNewBranch(e.target.value)}
                    className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Region *</label>
                  <input
                    required
                    value={newRegion}
                    onChange={(e) => setNewRegion(e.target.value)}
                    className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-4 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Location</label>
                  <input
                    value={newLocation}
                    onChange={(e) => setNewLocation(e.target.value)}
                    className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Business Unit</label>
                  <input
                    value={newBusinessUnit}
                    onChange={(e) => setNewBusinessUnit(e.target.value)}
                    className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Reporting Manager</label>
                  <input
                    value={newReportingManager}
                    onChange={(e) => setNewReportingManager(e.target.value)}
                    className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Approval Limit (₹L)</label>
                  <input
                    type="number"
                    min={0}
                    disabled={newRole === 'SYSTEM_ADMIN' || newRole === 'AUDITOR'}
                    value={newRole === 'SYSTEM_ADMIN' || newRole === 'AUDITOR' ? '0' : newApprovalLimit}
                    onChange={(e) => setNewApprovalLimit(e.target.value)}
                    className="w-full px-3 py-1.5 text-xs font-mono border border-slate-300 rounded-md disabled:bg-slate-50"
                  />
                </div>
              </div>

              <div>
                <div className="text-xs font-medium text-slate-700 mb-1.5">Authorised Loan Products</div>
                <div className="flex flex-wrap gap-4">
                  {ALL_LOAN_PRODUCTS.map((p) => (
                    <label key={p} className="inline-flex items-center gap-1.5 text-xs text-slate-700">
                      <input
                        type="checkbox"
                        checked={newProducts.includes(p)}
                        onChange={(e) =>
                          setNewProducts((prev) =>
                            e.target.checked ? [...prev, p] : prev.filter((item) => item !== p)
                          )
                        }
                        className="rounded border-slate-300"
                      />
                      <span>{LOAN_PRODUCT_LABELS[p]}</span>
                    </label>
                  ))}
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2 border-t border-slate-200">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Initial Strong Password *
                  </label>
                  <input
                    type="password"
                    required
                    value={newInitialPassword}
                    onChange={(e) => setNewInitialPassword(e.target.value)}
                    placeholder="Hashed with salted scrypt immediately"
                    className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md"
                  />
                  <label className="flex items-center gap-2 text-xs text-slate-600 mt-2">
                    <input
                      type="checkbox"
                      checked={newMustChangePassword}
                      onChange={(e) => setNewMustChangePassword(e.target.checked)}
                      className="rounded border-slate-300"
                    />
                    <span>Require password change on first login</span>
                  </label>
                </div>

                {newRole === 'SYSTEM_ADMIN' && (
                  <div>
                    <label className="block text-xs font-medium text-amber-800 mb-1">
                      Admin Re-Authentication Password *
                    </label>
                    <input
                      type="password"
                      required
                      value={createReauthPassword}
                      onChange={(e) => setCreateReauthPassword(e.target.value)}
                      placeholder="Confirm your current admin password"
                      className="w-full px-3 py-1.5 text-xs border border-amber-300 rounded-md"
                    />
                    <p className="text-[11px] text-amber-700 mt-1">
                      Required when creating a privileged System Administrator account.
                    </p>
                  </div>
                )}
              </div>

              <div className="flex justify-end gap-2 pt-3 border-t border-slate-200">
                <button
                  type="button"
                  onClick={() => setShowCreateModal(false)}
                  className="px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={busy === 'CREATE_USER'}
                  className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
                >
                  {busy === 'CREATE_USER' ? 'Creating...' : 'Create User Account'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* EDIT USER MODAL */}
      {editUser && (
        <div className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4 overflow-y-auto">
          <div className="bg-white border border-slate-200 rounded-lg w-full max-w-2xl overflow-hidden my-8">
            <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
              <h2 className="font-display text-base font-semibold text-slate-900">
                Edit User Profile &amp; RBAC Scope — <span className="font-mono">{editUser.id}</span>
              </h2>
              <button
                type="button"
                onClick={() => setEditUser(null)}
                className="p-1.5 text-slate-400 hover:text-slate-700"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleSaveEditUser} className="p-6 space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Full Name</label>
                  <input
                    required
                    value={editUser.name}
                    onChange={(e) => setEditUser({ ...editUser, name: e.target.value })}
                    className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Email</label>
                  <input
                    type="email"
                    required
                    value={editUser.email}
                    onChange={(e) => setEditUser({ ...editUser, email: e.target.value })}
                    className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Employee ID</label>
                  <input
                    value={editUser.employeeId || ''}
                    onChange={(e) => setEditUser({ ...editUser, employeeId: e.target.value })}
                    className="w-full px-3 py-1.5 text-xs font-mono border border-slate-300 rounded-md"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Phone</label>
                  <input
                    value={editUser.phone || ''}
                    onChange={(e) => setEditUser({ ...editUser, phone: e.target.value })}
                    className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Account Status</label>
                  <select
                    value={editUser.status}
                    onChange={(e) =>
                      setEditUser({ ...editUser, status: e.target.value as UserAccountStatus })
                    }
                    className="w-full px-3 py-1.5 text-xs bg-white border border-slate-300 rounded-md"
                  >
                    <option value="ACTIVE">Active</option>
                    <option value="INACTIVE">Inactive</option>
                    <option value="SUSPENDED">Suspended</option>
                    <option value="LOCKED">Locked</option>
                    <option value="ARCHIVED">Archived</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">RBAC Role</label>
                  <select
                    value={editUser.role}
                    onChange={(e) => setEditUser({ ...editUser, role: e.target.value as UserRole })}
                    className="w-full px-3 py-1.5 text-xs bg-white border border-slate-300 rounded-md"
                  >
                    {ALL_ROLES.map((r) => (
                      <option key={r} value={r}>
                        {USER_ROLE_LABELS[r]}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Branch</label>
                  <input
                    required
                    value={editUser.branch}
                    onChange={(e) => setEditUser({ ...editUser, branch: e.target.value })}
                    className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Region</label>
                  <input
                    required
                    value={editUser.region}
                    onChange={(e) => setEditUser({ ...editUser, region: e.target.value })}
                    className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Location</label>
                  <input
                    value={editUser.location || ''}
                    onChange={(e) => setEditUser({ ...editUser, location: e.target.value })}
                    className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Business Unit</label>
                  <input
                    value={editUser.businessUnit || ''}
                    onChange={(e) => setEditUser({ ...editUser, businessUnit: e.target.value })}
                    className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Reporting Manager</label>
                  <input
                    value={editUser.reportingManager || ''}
                    onChange={(e) => setEditUser({ ...editUser, reportingManager: e.target.value })}
                    className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md"
                  />
                </div>
              </div>

              {editRequiresReauth && (
                <div className="p-3 bg-amber-50 border border-amber-200 rounded-md space-y-2">
                  <div className="text-xs font-semibold text-amber-900">
                    Re-Authentication Required for Privileged Role Change (IAM-AUTH-004)
                  </div>
                  <input
                    type="password"
                    required
                    value={editReauthPassword}
                    onChange={(e) => setEditReauthPassword(e.target.value)}
                    placeholder="Confirm your current System Administrator password"
                    className="w-full px-3 py-1.5 text-xs bg-white border border-amber-300 rounded-md"
                  />
                </div>
              )}

              <div className="flex justify-end gap-2 pt-3 border-t border-slate-200">
                <button
                  type="button"
                  onClick={() => setEditUser(null)}
                  className="px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={busy === editUser.id}
                  className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
                >
                  {busy === editUser.id ? 'Saving...' : 'Save Account Changes'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* PASSWORD RESET MODAL (SINGLE-USE EXPIRING TOKEN) */}
      {resetTarget && (
        <div className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-lg w-full max-w-md overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
              <h2 className="font-display text-base font-semibold text-slate-900">
                Initiate Expiring Password Reset
              </h2>
              <button
                type="button"
                onClick={() => {
                  setResetTarget(null);
                  setIssuedReset(null);
                }}
                className="p-1.5 text-slate-400 hover:text-slate-700"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-6 space-y-4">
              <div className="text-xs text-slate-600">
                Target Account: <strong className="text-slate-900">{resetTarget.name}</strong> (
                <span className="font-mono">{resetTarget.id}</span> · {resetTarget.email})
              </div>

              {!issuedReset ? (
                <form onSubmit={handleInitiateReset} className="space-y-4">
                  <p className="text-xs text-slate-500">
                    Generates a cryptographically random, expiring single-use reset token (stored as SHA-256 hash only). Existing passwords are never retrievable. Confirm your System Administrator password to authorise.
                  </p>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">
                      Administrator Password Re-Authentication *
                    </label>
                    <input
                      type="password"
                      required
                      value={resetReauthPassword}
                      onChange={(e) => setResetReauthPassword(e.target.value)}
                      placeholder="Confirm your current password"
                      className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                    />
                  </div>
                  <div className="flex justify-end gap-2">
                    <button
                      type="button"
                      onClick={() => setResetTarget(null)}
                      className="px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md"
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      disabled={busy === 'RESET_INIT'}
                      className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
                    >
                      <Lock className="w-3.5 h-3.5" />
                      <span>{busy === 'RESET_INIT' ? 'Issuing...' : 'Issue Single-Use Reset Token'}</span>
                    </button>
                  </div>
                </form>
              ) : (
                <div className="space-y-4">
                  <div className="p-3 bg-amber-50 border border-amber-200 rounded-md text-[11px] text-amber-900">
                    <div className="font-semibold">
                      Local Development Delivery Only ({issuedReset.deliveryChannel || 'LOCAL_DEV_ONLY'})
                    </div>
                    <p className="mt-0.5">
                      {issuedReset.localOnlyNotice ||
                        'Local development delivery only. Production deployments must deliver reset links via an approved out-of-band secure channel and never return reset tokens in API responses.'}
                    </p>
                  </div>

                  <div className="p-4 bg-slate-50 border border-slate-200 rounded-md space-y-2">
                    <div className="text-xs font-semibold text-slate-900">
                      Single-Use Reset Token (Shown Once · Expires in {issuedReset.expiryMinutes} min)
                    </div>
                    <div className="flex items-center gap-2">
                      <input
                        type="text"
                        readOnly
                        value={issuedReset.resetToken}
                        className="flex-1 px-2.5 py-1.5 text-xs font-mono bg-white border border-slate-300 rounded-md select-all"
                      />
                      <button
                        type="button"
                        onClick={async () => {
                          try {
                            await navigator.clipboard.writeText(issuedReset.resetToken);
                            setCopiedResetToken(true);
                            setTimeout(() => setCopiedResetToken(false), 2000);
                          } catch {
                            // Clipboard unavailable
                          }
                        }}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-100 rounded-md whitespace-nowrap"
                      >
                        <Copy className="w-3.5 h-3.5" />
                        <span>{copiedResetToken ? 'Copied' : 'Copy'}</span>
                      </button>
                    </div>
                    <div className="text-[11px] text-slate-500">
                      Valid until {new Date(issuedReset.expiresAt).toLocaleString()}. Deliver securely to{' '}
                      {issuedReset.email} to redeem on the Sign-In screen. All prior active sessions for this user have
                      been revoked.
                    </div>
                  </div>
                  <div className="flex justify-end">
                    <button
                      type="button"
                      onClick={() => {
                        setResetTarget(null);
                        setIssuedReset(null);
                      }}
                      className="px-4 py-2 text-xs font-medium text-white bg-[#0B1F3A] hover:bg-slate-800 rounded-md"
                    >
                      Done
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
