import React, { useEffect, useState } from 'react';
import { CheckCircle2, Lock, Search, ShieldCheck } from 'lucide-react';
import { apiRequest } from '../api/client';
import {
  LOAN_PRODUCT_LABELS,
  USER_ROLE_LABELS,
  type AuditEvent,
  type OpenDecisionItem,
  type ProductPolicyRule,
  type UserAccount,
} from '../shared/types';

interface GovernanceViewProps {
  currentUser: UserAccount;
  onGovernanceChanged: () => Promise<void>;
}

interface GovernanceData {
  policies: ProductPolicyRule[];
  openDecisions: OpenDecisionItem[];
  users: UserAccount[];
  auditEvents: AuditEvent[];
  passcodeEnforced: boolean;
}

type GovTab = 'OPEN_DECISIONS' | 'POLICIES' | 'USERS_RBAC' | 'AUDIT_TRAIL';

export const GovernanceView: React.FC<GovernanceViewProps> = ({
  currentUser,
  onGovernanceChanged,
}) => {
  const [data, setData] = useState<GovernanceData | null>(null);
  const [tab, setTab] = useState<GovTab>('OPEN_DECISIONS');
  const [auditSearch, setAuditSearch] = useState('');
  const [newPasscode, setNewPasscode] = useState('');
  const [busy, setBusy] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const loadGovernance = async () => {
    const res = await apiRequest<GovernanceData>('/api/governance');
    setData(res);
  };

  useEffect(() => {
    loadGovernance();
  }, [currentUser.id]);

  const toggleOpenDecision = async (item: OpenDecisionItem) => {
    setFeedback(null);
    setBusy(item.id);
    try {
      const nextStatus = item.status === 'SIGNED_OFF' ? 'PENDING_SIGN_OFF' : 'SIGNED_OFF';
      await apiRequest(`/api/governance/open-decisions/${item.id}`, {
        method: 'PATCH',
        body: { status: nextStatus },
      });
      await loadGovernance();
      await onGovernanceChanged();
      setFeedback({ type: 'ok', text: `${item.id} updated to ${nextStatus}.` });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Update denied.' });
    } finally {
      setBusy(null);
    }
  };

  const updatePolicy = async (policy: ProductPolicyRule) => {
    setFeedback(null);
    setBusy(policy.product);
    try {
      await apiRequest(`/api/governance/policies/${policy.product}`, {
        method: 'PATCH',
        body: policy,
      });
      await loadGovernance();
      await onGovernanceChanged();
      setFeedback({ type: 'ok', text: `Saved new versioned policy for ${LOAN_PRODUCT_LABELS[policy.product]}.` });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Policy update failed.' });
    } finally {
      setBusy(null);
    }
  };

  const updateUser = async (userId: string, patch: Partial<UserAccount>) => {
    setFeedback(null);
    setBusy(userId);
    try {
      await apiRequest(`/api/governance/users/${userId}`, {
        method: 'PATCH',
        body: patch,
      });
      await loadGovernance();
      await onGovernanceChanged();
      setFeedback({ type: 'ok', text: 'User account permissions updated and audited.' });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Admin update denied.' });
    } finally {
      setBusy(null);
    }
  };

  const claimAdminPasscode = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    setBusy('CLAIM_PASS');
    try {
      await apiRequest('/api/auth/claim-admin', {
        method: 'POST',
        body: { passcode: newPasscode },
      });
      setNewPasscode('');
      await loadGovernance();
      await onGovernanceChanged();
      setFeedback({
        type: 'ok',
        text: 'Workspace passcode configured (scrypt hashed). Sign-in enforcement is now active.',
      });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Failed to set passcode.' });
    } finally {
      setBusy(null);
    }
  };

  if (!data) {
    return <div className="h-64 bg-white border border-slate-200 rounded-lg animate-pulse" />;
  }

  const filteredAudits = data.auditEvents.filter((ev) => {
    const q = auditSearch.trim().toLowerCase();
    if (!q) return true;
    return (
      ev.action.toLowerCase().includes(q) ||
      ev.actorName.toLowerCase().includes(q) ||
      ev.entityId.toLowerCase().includes(q) ||
      ev.summary.toLowerCase().includes(q)
    );
  });

  const signedCount = data.openDecisions.filter((d) => d.status === 'SIGNED_OFF').length;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold text-slate-900">
          Governance, Policy Configuration &amp; Audit Trail
        </h1>
        <p className="text-sm text-slate-600 mt-1">
          Manage Section 18 Open Decisions, versioned credit policies, 13-role RBAC accounts, and tamper-resistant audit logs.
        </p>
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

      {/* Governance Sub-Navigation */}
      <div className="border-b border-slate-200 flex items-center gap-6 overflow-x-auto">
        {(
          [
            ['OPEN_DECISIONS', `Open Decisions (${signedCount}/14 Signed Off)`],
            ['POLICIES', 'Product Policy Engine'],
            ['USERS_RBAC', `Users & RBAC Directory (${data.users.length})`],
            ['AUDIT_TRAIL', `Audit Trail (${data.auditEvents.length})`],
          ] as [GovTab, string][]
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

      {/* TAB 1: OPEN DECISIONS REGISTER (Section 18 OD-001..OD-014) */}
      {tab === 'OPEN_DECISIONS' && (
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200">
            <h2 className="font-display text-base font-semibold text-slate-900">
              Section 18 — Open Decisions &amp; Business Sign-Off Register
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Unresolved items use configurable placeholders. Signing off OD-002 unlocks marking product credit policies as Approved.
            </p>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500">
                  <th className="text-left font-medium px-6 py-3">ID</th>
                  <th className="text-left font-medium px-4 py-3">Decision / Business Input Required</th>
                  <th className="text-left font-medium px-4 py-3">Owner</th>
                  <th className="text-left font-medium px-4 py-3">Blocking Area</th>
                  <th className="text-left font-medium px-4 py-3">Status</th>
                  <th className="text-right font-medium px-6 py-3">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {data.openDecisions.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-50/60">
                    <td className="px-6 py-3 font-mono font-semibold text-slate-900 whitespace-nowrap">
                      {item.id}
                    </td>
                    <td className="px-4 py-3 text-slate-800">{item.decisionRequired}</td>
                    <td className="px-4 py-3 text-slate-600 whitespace-nowrap">{item.ownerToConfirm}</td>
                    <td className="px-4 py-3 text-slate-600 whitespace-nowrap">{item.blockingArea}</td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <span
                        className={`font-semibold ${
                          item.status === 'SIGNED_OFF' ? 'text-emerald-700' : 'text-amber-700'
                        }`}
                      >
                        {item.status === 'SIGNED_OFF' ? 'Signed Off' : 'Pending Sign-Off'}
                      </span>
                      {item.signedOffBy && (
                        <div className="text-[11px] text-slate-400">{item.signedOffBy}</div>
                      )}
                    </td>
                    <td className="px-6 py-3 text-right whitespace-nowrap">
                      {currentUser.role !== 'AUDITOR' && (
                        <button
                          type="button"
                          disabled={busy === item.id}
                          onClick={() => toggleOpenDecision(item)}
                          className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:underline disabled:opacity-50"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          <span>{item.status === 'SIGNED_OFF' ? 'Reopen' : 'Record Sign-Off'}</span>
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* TAB 2: VERSIONED PRODUCT POLICY ENGINE (FR-CRED-001..005) */}
      {tab === 'POLICIES' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {data.policies.map((pol) => (
            <PolicyEditorCard
              key={pol.product}
              policy={pol}
              disabled={busy === pol.product || currentUser.role === 'AUDITOR'}
              onSave={updatePolicy}
            />
          ))}
        </div>
      )}

      {/* TAB 3: USERS, ROLES & RBAC ADMINISTRATION (FR-AUTH-001..005) */}
      {tab === 'USERS_RBAC' && (
        <div className="space-y-6">
          {currentUser.role === 'SYSTEM_ADMIN' && !data.passcodeEnforced && (
            <form
              onSubmit={claimAdminPasscode}
              className="bg-white border border-slate-200 rounded-lg p-5 flex flex-col sm:flex-row sm:items-end justify-between gap-4"
            >
              <div className="space-y-1">
                <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                  <Lock className="w-4 h-4 text-blue-700" />
                  <span>Enable Production Workspace Passcode (Optional)</span>
                </div>
                <p className="text-xs text-slate-500">
                  Currently in sandbox evaluation mode. Setting a passcode hashes it on the server with scrypt and enforces password + MFA sign-in.
                </p>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <input
                  type="password"
                  required
                  minLength={8}
                  value={newPasscode}
                  onChange={(e) => setNewPasscode(e.target.value)}
                  placeholder="Min 8 characters..."
                  className="px-3 py-2 text-xs border border-slate-300 rounded-md w-48"
                />
                <button
                  type="submit"
                  disabled={busy === 'CLAIM_PASS'}
                  className="px-3.5 py-2 text-xs font-medium text-white bg-[#0B1F3A] hover:bg-slate-800 rounded-md whitespace-nowrap"
                >
                  Enable Passcode
                </button>
              </div>
            </form>
          )}

          <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
              <div>
                <h2 className="font-display text-base font-semibold text-slate-900">
                  13-Role RBAC User Directory &amp; Authority Limits
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  System Administrator manages activation, lockout, and MFA policies (with zero automatic credit approval authority).
                </p>
              </div>
              {currentUser.role !== 'SYSTEM_ADMIN' && (
                <span className="text-xs text-slate-500">Switch to System Administrator to modify accounts</span>
              )}
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500">
                    <th className="text-left font-medium px-6 py-3">User &amp; Email</th>
                    <th className="text-left font-medium px-4 py-3">Assigned Role</th>
                    <th className="text-left font-medium px-4 py-3">Branch / Scope</th>
                    <th className="text-right font-medium px-4 py-3">Approval Authority</th>
                    <th className="text-left font-medium px-4 py-3">MFA Policy</th>
                    <th className="text-left font-medium px-4 py-3">Account Status</th>
                    <th className="text-right font-medium px-6 py-3">Admin Controls</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {data.users.map((u) => (
                    <tr key={u.id} className="hover:bg-slate-50/60">
                      <td className="px-6 py-3">
                        <div className="font-medium text-slate-900">{u.name}</div>
                        <div className="text-slate-500 font-mono text-[11px]">{u.email}</div>
                      </td>
                      <td className="px-4 py-3 font-medium text-slate-800 whitespace-nowrap">
                        {USER_ROLE_LABELS[u.role]}
                      </td>
                      <td className="px-4 py-3 text-slate-600 whitespace-nowrap">
                        {u.branch} · {u.region}
                        {u.dsaCode ? ` · ${u.dsaCode}` : ''}
                      </td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-800 whitespace-nowrap">
                        {u.approvalLimitLakhs > 0 ? `Up to ₹${u.approvalLimitLakhs}L` : 'None'}
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <span className={u.mfaEnabled ? 'text-emerald-700 font-medium' : 'text-slate-500'}>
                          {u.mfaEnabled ? 'Enforced' : 'Optional'}
                        </span>
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <span
                          className={`font-semibold ${
                            u.status === 'ACTIVE'
                              ? 'text-emerald-700'
                              : u.status === 'LOCKED'
                              ? 'text-red-700'
                              : 'text-slate-500'
                          }`}
                        >
                          {u.status}
                        </span>
                      </td>
                      <td className="px-6 py-3 text-right whitespace-nowrap">
                        {currentUser.role === 'SYSTEM_ADMIN' && (
                          <div className="inline-flex items-center gap-3">
                            <button
                              type="button"
                              disabled={busy === u.id}
                              onClick={() => updateUser(u.id, { mfaEnabled: !u.mfaEnabled })}
                              className="text-blue-700 hover:underline font-medium"
                            >
                              Toggle MFA
                            </button>
                            {u.id !== currentUser.id && (
                              <button
                                type="button"
                                disabled={busy === u.id}
                                onClick={() =>
                                  updateUser(u.id, {
                                    status: u.status === 'ACTIVE' ? 'LOCKED' : 'ACTIVE',
                                  })
                                }
                                className="text-slate-700 hover:text-slate-900 font-medium"
                              >
                                {u.status === 'ACTIVE' ? 'Lock' : 'Activate'}
                              </button>
                            )}
                          </div>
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

      {/* TAB 4: TAMPER-RESISTANT AUDIT TRAIL (NFR-005 & Section 14) */}
      {tab === 'AUDIT_TRAIL' && (
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-[#0B1F3A]" />
              <div>
                <h2 className="font-display text-base font-semibold text-slate-900">
                  Append-Only Security &amp; Origination Audit Trail
                </h2>
                <p className="text-xs text-slate-500">
                  Records material data changes, workflow transitions, document verifications, integrations, and approvals.
                </p>
              </div>
            </div>
            <div className="relative w-64">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                value={auditSearch}
                onChange={(e) => setAuditSearch(e.target.value)}
                placeholder="Filter action, actor, or ID..."
                className="w-full pl-9 pr-3 py-1.5 text-xs border border-slate-300 rounded-md"
              />
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500">
                  <th className="text-left font-medium px-6 py-3">Timestamp</th>
                  <th className="text-left font-medium px-4 py-3">Actor &amp; Role</th>
                  <th className="text-left font-medium px-4 py-3">Action &amp; Entity</th>
                  <th className="text-left font-medium px-4 py-3">Details / Before → After</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {filteredAudits.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-50/60">
                    <td className="px-6 py-3 font-mono text-slate-500 whitespace-nowrap">
                      {new Date(ev.timestamp).toLocaleString()}
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <div className="font-medium text-slate-900">{ev.actorName}</div>
                      <div className="text-[11px] text-slate-500">{USER_ROLE_LABELS[ev.actorRole]}</div>
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <div className="font-mono font-semibold text-slate-900">{ev.action}</div>
                      <div className="font-mono text-[11px] text-blue-700">
                        {ev.entityType} · {ev.entityId}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-slate-700">
                      <div>{ev.summary}</div>
                      {(ev.before || ev.after) && (
                        <div className="font-mono text-[11px] text-slate-500 mt-0.5">
                          {ev.before || '—'} → {ev.after || '—'}
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
};

const PolicyEditorCard: React.FC<{
  policy: ProductPolicyRule;
  disabled: boolean;
  onSave: (p: ProductPolicyRule) => Promise<void>;
}> = ({ policy, disabled, onSave }) => {
  const [form, setForm] = useState(policy);

  useEffect(() => {
    setForm(policy);
  }, [policy.version, policy.status]);

  return (
    <div className="bg-white border border-slate-200 rounded-lg p-6 flex flex-col justify-between space-y-5">
      <div className="space-y-4">
        <div className="border-b border-slate-200 pb-3">
          <h3 className="font-display text-base font-semibold text-slate-900">
            {LOAN_PRODUCT_LABELS[form.product]}
          </h3>
          <div className="text-xs text-slate-500 mt-0.5 font-mono">{form.version}</div>
          <div
            className={`text-xs font-semibold mt-1 ${
              form.status === 'APPROVED' ? 'text-emerald-700' : 'text-amber-700'
            }`}
          >
            {form.status === 'APPROVED' ? 'Approved Policy' : 'Placeholder (Pending OD-002)'}
          </div>
        </div>

        <div className="grid grid-cols-2 gap-3 text-xs">
          <label className="block">
            <span className="text-slate-600">Max FOIR (%)</span>
            <input
              type="number"
              disabled={disabled}
              value={form.maxFoirPct}
              onChange={(e) => setForm((p) => ({ ...p, maxFoirPct: Number(e.target.value) }))}
              className="mt-1 w-full px-2.5 py-1.5 font-mono border border-slate-300 rounded"
            />
          </label>
          <label className="block">
            <span className="text-slate-600">Max LTV (%)</span>
            <input
              type="number"
              disabled={disabled}
              value={form.maxLtvPct}
              onChange={(e) => setForm((p) => ({ ...p, maxLtvPct: Number(e.target.value) }))}
              className="mt-1 w-full px-2.5 py-1.5 font-mono border border-slate-300 rounded"
            />
          </label>
          <label className="block">
            <span className="text-slate-600">Min Bureau Score</span>
            <input
              type="number"
              disabled={disabled}
              value={form.minBureauScore}
              onChange={(e) => setForm((p) => ({ ...p, minBureauScore: Number(e.target.value) }))}
              className="mt-1 w-full px-2.5 py-1.5 font-mono border border-slate-300 rounded"
            />
          </label>
          <label className="block">
            <span className="text-slate-600">Base ROI (% p.a.)</span>
            <input
              type="number"
              step="0.05"
              disabled={disabled}
              value={form.baseInterestRatePct}
              onChange={(e) => setForm((p) => ({ ...p, baseInterestRatePct: Number(e.target.value) }))}
              className="mt-1 w-full px-2.5 py-1.5 font-mono border border-slate-300 rounded"
            />
          </label>
          <label className="block">
            <span className="text-slate-600">Max Tenure (Mos)</span>
            <input
              type="number"
              disabled={disabled}
              value={form.maxTenureMonths}
              onChange={(e) => setForm((p) => ({ ...p, maxTenureMonths: Number(e.target.value) }))}
              className="mt-1 w-full px-2.5 py-1.5 font-mono border border-slate-300 rounded"
            />
          </label>
          <label className="block">
            <span className="text-slate-600">Max Loan (Lakhs)</span>
            <input
              type="number"
              disabled={disabled}
              value={form.maxLoanAmountLakhs}
              onChange={(e) => setForm((p) => ({ ...p, maxLoanAmountLakhs: Number(e.target.value) }))}
              className="mt-1 w-full px-2.5 py-1.5 font-mono border border-slate-300 rounded"
            />
          </label>
        </div>

        <label className="block text-xs">
          <span className="text-slate-600">Policy Status</span>
          <select
            disabled={disabled}
            value={form.status}
            onChange={(e) =>
              setForm((p) => ({ ...p, status: e.target.value as ProductPolicyRule['status'] }))
            }
            className="mt-1 w-full px-2.5 py-1.5 bg-white border border-slate-300 rounded"
          >
            <option value="PLACEHOLDER_UNAPPROVED">Placeholder (Unapproved)</option>
            <option value="APPROVED">Approved (Requires OD-002 Sign-Off)</option>
          </select>
        </label>
      </div>

      {!disabled && (
        <button
          type="button"
          onClick={() => onSave(form)}
          className="w-full px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md"
        >
          Save Versioned Policy
        </button>
      )}
    </div>
  );
};
